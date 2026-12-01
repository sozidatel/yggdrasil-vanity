# Yggdrasil Vanity

Vanity address generator for the Yggdrasil network. This fork adds native
Metal search on Apple Silicon and fixes OpenCL seed generation and IPv6
address encoding. It is based on [AveryanAlex/yggdrasil-vanity](https://github.com/AveryanAlex/yggdrasil-vanity).

## Binary builds

Build this fork from source with `cargo build --release --locked`.
Windows and Linux binaries for the original project are available in its
[upstream releases](https://github.com/AveryanAlex/yggdrasil-vanity/releases).

## Basic usage (just search high addresses)

```shell
# build and run from source
cargo run --release
# or download and run
./yggdrasil-vanity
```

## Apple Silicon

Build with Rust and the Xcode Command Line Tools. The release binary embeds
the Metal shader and its Ed25519 base-point table.

```shell
cargo build --release --locked
./target/release/yggdrasil-vanity --metal
./target/release/yggdrasil-vanity --metal -r 'dead:beef' -f matches.csv > /dev/null
```

`--metal` uses the integrated GPU. The default backend is OpenCL, and
`-c` selects the CPU. Each search runs until interrupted with Ctrl-C.
The miner prints matches that reach or tie the best height seen for each
pattern. With `-f`, it also appends the private keys and addresses to a CSV.
New CSV files on Unix are created with owner-only permissions.

The Metal kernel generates the public keys in groups of eight using one
field inversion per group and an 8-bit Ed25519 base-point table. Each
candidate gets a fresh 32-byte seed from the operating-system-seeded RNG.
At startup the miner compares test keys from Metal with `ed25519-dalek`.
It also re-derives each reported public key on the CPU. For a single literal
such as `1234:5678`, the GPU can discard keys missing the first four-digit
IPv6 group. The CPU checks the full regex against the canonical address.

## Regex matching

Pass -r "regex" argument (you can do it multiple times of you want search for multiple patterns) to search only for adresses matching given regex.

Example:

```shell
./yggdrasil-vanity -r "" -r "^([0-9a-f]*:){2}:" -r "^([0-9a-f]*:){2}[0-9a-f]{0,2}:0:" -r "^([0-9a-f]*:){3}0:" -r "1234:5678"
# or use cargo run --release -- -r "" ... if you want to build from source
```

## Benchmarks

The table gives end-to-end rates in millions of candidate keys per second
on a battery-powered MacBook Pro with a 40-core M3 Max GPU.

| Search | Original OpenCL (`6cd5b2f`) | Metal (`--metal`) | Speedup |
| --- | ---: | ---: | ---: |
| Highest address | 9.48 | 21.17 | 2.23× |
| `-r '1234:5678'` | 5.72 | 21.26 | 3.72× |

Both binaries used release builds, the default batch of 1,048,576 keys and
`-i 2`, with stdout redirected to `/dev/null`. Each figure is the median
of six two-second intervals from two runs in opposite order, discarding the
first interval of each run. These rates include seed generation and matching.

The upstream project also reports OpenCL measurements on two other GPUs.

- AMD Radeon RX 6800 XT: 25 MH/s
- Intel Iris Xe TGL GT2 (integrated in i5-1135G7): 0.67 MH/s

Feel free to add your results and report hardware-specific issues!

## Credits
- [Metal shader and table generator attributions](metal/THIRD_PARTY_LICENSE)
- [nano-vanity](https://github.com/PlasmaPower/nano-vanity) for ed25519 OpenCL kernel
- [opencl_brute](https://github.com/bkerler/opencl_brute) for sha512 OpenCL kernel
