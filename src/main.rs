#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{fs, io::Write, sync::Mutex};

use clap::Parser;
use cpu::run_cpu;
use gpu::run_opencl;
use handler::Matcher;

mod cpu;
mod gpu;
mod handler;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod metal;

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
pub struct Args {
    /// Search with the CPU
    #[arg(short = 'c', long, default_value_t = false)]
    disable_opencl: bool,

    /// Search with the native Apple Silicon Metal backend
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[arg(long, conflicts_with_all = ["disable_opencl", "local_work_size", "global_work_size", "platform_idx", "device_idx"])]
    metal: bool,

    /// Number of candidate keys per GPU batch
    #[arg(short, long, default_value_t = 1024 * 1024, value_parser = parse_batch)]
    threads: usize,

    /// OpenCL local work size
    #[arg(short, long)]
    local_work_size: Option<usize>,

    /// Override the OpenCL batch size (including its buffers)
    #[arg(short, long, value_parser = parse_batch)]
    global_work_size: Option<usize>,

    /// OpenCL platform index
    #[arg(short, long, default_value_t = 0)]
    platform_idx: usize,

    /// OpenCL device index
    #[arg(short, long, default_value_t = 0)]
    device_idx: usize,

    /// Regex pattern to search
    #[arg(short, long)]
    regexes: Option<Vec<String>>,

    /// Log hashrate every N seconds
    #[arg(short = 'i', long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..))]
    log_interval: u64,

    /// CSV file to write results to
    #[arg(short = 'f', long)]
    csv_file: Option<String>,
}

fn parse_batch(s: &str) -> Result<usize, String> {
    let n: usize = s.parse().map_err(|_| "expected a positive batch size")?;
    if n == 0 || n > isize::MAX as usize / 32 {
        return Err("batch size is out of range".into());
    }
    Ok(n)
}

fn main() {
    let child = std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(main_)
        .unwrap();

    child.join().unwrap();
}

fn main_() {
    let args = Args::parse();

    let regexes = match args.regexes.clone() {
        Some(r) => r,
        None => vec![String::from("")],
    };
    let compiled_regexes: Vec<_> = regexes.iter().map(|r| Matcher::new(r).unwrap()).collect();

    let csv_file = args.csv_file.clone().map(|path| {
        let mut options = fs::OpenOptions::new();
        options.append(true).create(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut f = options.open(path).unwrap();
        if f.metadata().unwrap().len() == 0 {
            f.write_all("timestamp,address,height,regex,privatekey\n".as_bytes())
                .unwrap();
        }
        Mutex::new(f)
    });

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    if args.metal {
        if let Err(err) = metal::run_metal(&args, &regexes, compiled_regexes, &csv_file) {
            eprintln!("Metal: {err}");
            std::process::exit(1);
        }
        return;
    }
    if !args.disable_opencl {
        if let Err(err) = run_opencl(&args, &regexes, compiled_regexes, &csv_file) {
            eprintln!("OpenCL: {err}");
            std::process::exit(1);
        }
    } else {
        run_cpu(&args, &regexes, compiled_regexes, &csv_file)
    }
}
