use std::fs;
use std::sync::atomic::AtomicU8;
use std::sync::mpsc;
use std::sync::Arc;
use std::sync::Mutex;
use std::thread;
use std::time;

use chrono::SecondsFormat;
use chrono::Utc;
use ocl::builders::ProgramBuilder;
use ocl::flags::MemFlags;
use ocl::Buffer;
use ocl::Device;
use ocl::Platform;
use ocl::ProQue;
use ocl::Result;
use rand::RngCore;
use rayon::prelude::*;

use crate::handler::{handle_keypair, Matcher};
use crate::Args;

#[derive(Clone, Copy)]
struct GpuOptions {
    pub platform_idx: usize,
    pub device_idx: usize,
    pub threads: usize,
    pub local_work_size: Option<usize>,
}

struct Gpu {
    kernel: ocl::Kernel,
    results: Buffer<u8>,
    keys: Buffer<u8>,
}

impl Gpu {
    pub fn new(opts: GpuOptions) -> Result<Gpu> {
        let mut prog_bldr = ProgramBuilder::new();
        prog_bldr
            .src(include_str!("../kernel/sha512.cl"))
            .src(include_str!("../kernel/curve25519-constants.cl"))
            .src(include_str!("../kernel/curve25519-constants2.cl"))
            .src(include_str!("../kernel/curve25519.cl"))
            .src(include_str!("../kernel/entry.cl"));
        let platforms = Platform::list();
        if platforms.is_empty() {
            return Err("No OpenCL platforms exist (check your drivers and OpenCL setup)".into());
        }
        if opts.platform_idx >= platforms.len() {
            return Err(format!(
                "Platform index {} too large (max {})",
                opts.platform_idx,
                platforms.len() - 1
            )
            .into());
        }
        let platform = platforms[opts.platform_idx];
        let devices = Device::list_all(platform)?;
        let device = *devices.get(opts.device_idx).ok_or_else(|| {
            format!(
                "OpenCL device {} unavailable ({} devices on this platform)",
                opts.device_idx,
                devices.len()
            )
        })?;
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        if device.vendor()? == "Apple" && device.name()?.starts_with("Apple M") {
            prog_bldr.cmplr_def("YGG_BATCH_INVERSION", 1);
        }
        let pro_que = ProQue::builder()
            .prog_bldr(prog_bldr)
            .platform(platform)
            .device(device)
            .dims(32 * opts.threads)
            .build()?;

        eprintln!("Initializing GPU {} {}", device.vendor()?, device.name()?);

        let results = pro_que
            .buffer_builder::<u8>()
            .flags(MemFlags::new().write_only().host_read_only())
            .build()?;
        let keys = pro_que
            .buffer_builder::<u8>()
            .flags(MemFlags::new().read_only().host_write_only())
            .build()?;

        let kernel = {
            let mut kernel_builder = pro_que.kernel_builder("generate_pubkey");
            kernel_builder
                .global_work_size(opts.threads)
                .arg(&results)
                .arg(&keys);
            if let Some(local_work_size) = opts.local_work_size {
                kernel_builder.local_work_size(local_work_size);
            }
            kernel_builder.build()?
        };

        Ok(Gpu {
            kernel,
            results,
            keys,
        })
    }

    pub fn compute(&mut self) -> Result<()> {
        unsafe {
            self.kernel.enq()?;
        }
        Ok(())
    }

    pub fn read_keys(&mut self, results: &mut [u8]) -> Result<()> {
        self.results.read(results).enq()?;
        Ok(())
    }

    pub fn write_seeds(&mut self, keys: &[u8]) -> Result<()> {
        self.keys.write(keys).enq()?;
        Ok(())
    }
}

pub fn run_opencl(
    args: &Args,
    regexes: &[String],
    compiled_regexes: Vec<Matcher>,
    csv_file: &Option<Mutex<fs::File>>,
) -> Result<()> {
    let threads = args.global_work_size.unwrap_or(args.threads);
    if let Some(local) = args.local_work_size {
        if threads.checked_rem(local) != Some(0) {
            return Err(
                "OpenCL local work size must be a positive divisor of the batch size".into(),
            );
        }
    }
    let mut gpu = Gpu::new(GpuOptions {
        platform_idx: args.platform_idx,
        device_idx: args.device_idx,
        threads,
        local_work_size: args.local_work_size,
    })?;
    let pubkeys = Arc::new(Mutex::new(vec![0; 32 * threads]));
    let next_seeds = Arc::new(Mutex::new(vec![0; 32 * threads]));
    let current_seeds = Arc::new(Mutex::new(vec![0; 32 * threads]));

    let (start_write_compute_tx, start_write_compute_rx) = mpsc::channel::<()>();
    let (seeds_wrote_tx, seeds_wrote_rx) = mpsc::channel::<()>();
    let (start_keys_read_tx, start_keys_read_rx) = mpsc::channel::<()>();
    let (keys_read_tx, pubkeys_read_rx) = mpsc::channel::<()>();

    let _gpu_thread = {
        let seeds = next_seeds.clone();
        let pubkeys = pubkeys.clone();
        thread::spawn(move || loop {
            keys_read_tx.send(()).unwrap();
            start_write_compute_rx.recv().unwrap();

            gpu.write_seeds(&seeds.lock().unwrap()).unwrap();
            seeds_wrote_tx.send(()).unwrap();

            gpu.compute().unwrap();

            start_keys_read_rx.recv().unwrap();
            gpu.read_keys(&mut pubkeys.lock().unwrap()).unwrap();
        })
    };

    let max_leading_zeros: Vec<AtomicU8> = (0..(compiled_regexes.len()))
        .map(|_| AtomicU8::new(0))
        .collect();
    let mut first_run = true;

    gen_random_seeds(&mut next_seeds.lock().unwrap());

    let mut start = time::Instant::now();
    let mut iters = 0u64;

    loop {
        start_write_compute_tx.send(()).unwrap();

        pubkeys_read_rx.recv().unwrap();
        if !first_run {
            handle_keypairs(
                &current_seeds.lock().unwrap(),
                &pubkeys.lock().unwrap(),
                regexes,
                &compiled_regexes,
                &max_leading_zeros,
                csv_file,
            );
            iters += threads as u64;
        }
        start_keys_read_tx.send(()).unwrap();

        gen_random_seeds(&mut current_seeds.lock().unwrap());
        seeds_wrote_rx.recv().unwrap();
        std::mem::swap(
            &mut *current_seeds.lock().unwrap(),
            &mut *next_seeds.lock().unwrap(),
        );

        let elapsed = start.elapsed();
        if !first_run && elapsed.as_secs() >= args.log_interval {
            let hashrate = iters as f64 / elapsed.as_secs_f64() / 1_000_000.0;
            eprintln!(
                "{} Hashrate: {:.2} MH/s",
                Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
                hashrate
            );
            start = time::Instant::now();
            iters = 0;
        }
        if first_run {
            first_run = false;
        }
    }
}

fn handle_keypairs(
    seeds: &[u8],
    pubkeys: &[u8],
    regex_sources: &[String],
    regexes: &[Matcher],
    max_leading_zeros: &[AtomicU8],
    csv_file: &Option<Mutex<fs::File>>,
) {
    pubkeys
        .par_chunks_exact(32)
        .zip(seeds.par_chunks_exact(32))
        .for_each(|(pk, seed)| {
            handle_keypair(
                seed,
                pk,
                regex_sources,
                regexes,
                max_leading_zeros,
                csv_file,
            )
        });
}

fn gen_random_seeds(seeds: &mut [u8]) {
    seeds.par_chunks_mut(128 * 1024).for_each(|seed| {
        rand::thread_rng().fill_bytes(seed);
    })
}

#[cfg(test)]
mod tests {
    use super::{gen_random_seeds, Gpu, GpuOptions};
    use ed25519_dalek::SigningKey;

    #[test]
    fn fills_seeds_in_incomplete_chunks() {
        for batch in [1, 4097] {
            let mut seeds = vec![0; batch * 32];
            gen_random_seeds(&mut seeds);
            assert!(seeds.chunks_exact(32).all(|seed| seed != [0; 32]));
        }
    }

    #[test]
    #[ignore = "requires an OpenCL device"]
    fn opencl_partial_batch_matches_cpu() {
        let threads = 37;
        let mut gpu = Gpu::new(GpuOptions {
            platform_idx: 0,
            device_idx: 0,
            threads,
            local_work_size: None,
        })
        .unwrap();
        let mut seeds = vec![0; threads * 32];
        gen_random_seeds(&mut seeds);
        let mut keys = vec![0; seeds.len()];
        gpu.write_seeds(&seeds).unwrap();
        gpu.compute().unwrap();
        gpu.read_keys(&mut keys).unwrap();
        for (seed, key) in seeds.chunks_exact(32).zip(keys.chunks_exact(32)) {
            assert_eq!(
                SigningKey::from_bytes(seed.try_into().unwrap())
                    .verifying_key()
                    .as_bytes(),
                key
            );
        }
    }
}
