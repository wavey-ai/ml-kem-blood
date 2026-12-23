# ml-kem-blood

> [!WARNING]
> **EARLY PRE-ALPHA AND UNAUDITED — DO NOT USE IN PRODUCTION.**
> This library has not undergone an independent cryptographic or side-channel audit, and its APIs may change. Best-effort in-place wiping uses `std.mem.volatile_zero` / `std.mem.volatile_zero_slice`, which cannot guarantee erasure of CPU registers or LLVM backend spill slots. Do not deploy for sensitive keys without an independent security review.

Pure Blood implementation of **NIST FIPS 203 ML-KEM-768** (`k = 3`, `q = 3329`, `η₁ = 2`, `η₂ = 2`, `d_u = 10`, `d_v = 4`), built strictly on **stock upstream `blood 0.0.19`** (`std.crypto` + `std.sys.Random`).

- **100% safe Blood**: zero `std.Unsafe`, zero FFI, zero third-party dependencies.
- **Minimal capability surface**: `caps: [.Random]` only (no `.Fs`, `.Net`, `.Process`, or `.Env`).
- **Zero heap allocations** on all deterministic and decapsulation paths (`mlkem768_keygen_from_seed_into`, `mlkem768_encaps_from_seed_into`, `mlkem768_decaps`, `mlkem768_decaps_into`), asserted in tests with `std.perf.heap_allocs()`.
- **FIPS 203 compliant**:
  - Final `K-PKE.KeyGen` domain separation (`d || 0x03`, `k = 3`).
  - Strict encapsulation key validation: length `1184` and every 12-bit coefficient `< 3329` (FIPS 203 §7.2).
  - Strict decapsulation key validation: length `2400`, constant-time embedded `H(ek)` hash verification, and embedded `ek` modulus check (FIPS 203 §7.3).
  - Constant-time Barrett `Compress_d` without hardware integer division.
  - Constant-time Montgomery Cooley-Tukey NTT / Gentleman-Sande InvNTT.
  - Constant-time implicit rejection (`K̄ = SHAKE256(z || ct, 32)`) selected via `std.crypto.ct_mask_u64` without secret-dependent branches.
  - Best-effort wiping of secret seeds, polynomials, and staging buffers via `std.mem.volatile_zero` / `std.mem.volatile_zero_slice`; `mlkem768_decaps_into` also zeroes `ss_out` on error.

## Installation

Add `ml_kem` from Git using `blood pkg`:

```sh
blood pkg add github:wavey-ai/ml-kem-blood@v0.1.0 --name ml_kem --caps Random
blood pkg lock
```

Or declare it in `package.blood`:

```blood
Package {
    name: "my_app"
    caps: [.Random]
    deps: [
        Dep {
            name: "ml_kem"
            source: .Git { url: "https://github.com/wavey-ai/ml-kem-blood.git", tag: "v0.1.0" }
            caps: [.Random]
        }
    ]
}
```

Tested on stock upstream **`blood 0.0.19`**:

```sh
blood check
blood test
blood test --engine native
blood lint
```

## Usage

### Randomized (`ML-KEM.KeyGen`, `ML-KEM.Encaps`, `ML-KEM.Decaps`)

```blood
let ek: [u8; 1184] = [0u8; 1184]
let dk: [u8; 2400] = [0u8; 2400]
let ct: [u8; 1088] = [0u8; 1088]
defer std.mem.volatile_zero(mut dk)

ml_kem.mlkem768_keygen_into(mut ek, mut dk)?
let ss_sender: [u8; 32] = ml_kem.mlkem768_encaps_into(ek, mut ct)?
let ss_receiver: [u8; 32] = ml_kem.mlkem768_decaps(dk, ct)?
assert std.bytes.eq(ss_sender, ss_receiver)
```

### Deterministic / Zero-Allocation (`*_from_seed_into`, `mlkem768_decaps_into`)

```blood
let ek: [u8; 1184] = [0u8; 1184]
let dk: [u8; 2400] = [0u8; 2400]
let ct: [u8; 1088] = [0u8; 1088]
let ss_out: [u8; 32] = [0u8; 32]

ml_kem.mlkem768_keygen_from_seed_into(d, z, mut ek, mut dk)
let ss_enc: [u8; 32] = ml_kem.mlkem768_encaps_from_seed_into(ek, m, mut ct)?
ml_kem.mlkem768_decaps_into(dk, ct, mut ss_out)?
assert std.bytes.eq(ss_enc, ss_out)
```

## API (`namespace ml_kem`)

### Constants

| Constant | Value | Description |
|---|---:|---|
| `MLKEM768_EK_LEN` | `1184` | Encapsulation (public) key length in bytes |
| `MLKEM768_DK_LEN` | `2400` | Decapsulation (secret) key length in bytes |
| `MLKEM768_CT_LEN` | `1088` | Ciphertext length in bytes |
| `MLKEM768_SS_LEN` | `32` | Shared secret length in bytes |

### Errors

- `MlKemError.InvalidEncapsulationKey` — `ek.len != 1184` or a decoded 12-bit coefficient is `>= 3329`.
- `MlKemError.InvalidDecapsulationKey` — `dk.len != 2400`, embedded `H(ek)` hash mismatch, or embedded `ek` has a coefficient `>= 3329`.
- `MlKemError.InvalidCiphertext` — `ct.len != 1088`.

### Functions

| Function | Effects / Failures | Heap Allocs |
|---|---|---:|
| `mlkem768_keygen_into(mut ek_out, mut dk_out)` | `needs { std.sys.Random } fails { std.os.Errno }` | OS RNG `Vec` only |
| `mlkem768_encaps_into(ek, mut ct_out) -> [u8; 32]` | `needs { std.sys.Random } fails { MlKemError, std.os.Errno }` | OS RNG `Vec` only |
| `mlkem768_keygen_from_seed_into(d, z, mut ek_out, mut dk_out)` | pure | `0` |
| `mlkem768_encaps_from_seed_into(ek, m, mut ct_out) -> [u8; 32]` | `fails { MlKemError }` | `0` |
| `mlkem768_decaps_into(dk, ct, mut ss_out)` | `fails { MlKemError }` | `0` |
| `mlkem768_decaps(dk, ct) -> [u8; 32]` | `fails { MlKemError }` | `0` |

## Verification & KAT Cross-Check

Deterministic outputs for `d = [0x42; 32]`, `z = [0x99; 32]`, `m = [0x5a; 32]` match NIST FIPS 203 / Rust `fips203 0.4.3` byte-for-byte:

| Artifact | Value / BLAKE3 Digest |
|---|---|
| `BLAKE3(ek)` | `fa88246c20b3b266f6dd762098c644f8758af78f1214964c87e50ac969082eb3` |
| `BLAKE3(dk)` | `a63518233aacc2e004574be0584c1ec17bae1b9d4c0a2d9c51f85bde847c5167` |
| `BLAKE3(ct)` | `7009ed573696212c03f7a1dc25d2ed804b0579ea8c478fa25420ec162f794f20` |
| `ss` (raw hex) | `aaf0c3ab6d9f20c9b41099880b2a9430ba0273ef006b2292509683d9572831a9` |

`ml_kem_tests.blood` verifies:
- Byte-for-byte KAT match (`ek`, `dk`, `ct`, `ss`) with `0` heap allocations.
- Implicit rejection exact match (`K̄ == SHAKE256(z || bad_ct, 32)`) across multiple seeds and ciphertext tamper offsets (`u₀`, `u₂`, `v`).
- Rejection of wrong-length keys/ciphertexts, non-canonical `ek` coefficients (`3329` at slot 0 and slot 767), corrupted `H(ek)` in `dk`, and non-canonical `ek` embedded in `dk` even with a recomputed `H(ek)`, plus `ss_out` zeroing on every failure path.
- End-to-end randomized roundtrips using `std.sys.Random.Live`.

## Benchmarks

5 trials × 2,000 iterations per operation (median and min–max range across trials, single thread, native LLVM builds).

### Apple M4 (`arm64`, stock `blood 0.0.19`)

| Operation | Median | Range (5 trials) | Throughput |
|---|---:|---:|---:|
| KeyGen | **11.32 µs** | 11.27–13.53 µs | ~88,300 / s |
| Encaps | **10.60 µs** | 10.56–10.77 µs | ~94,300 / s |
| Decaps | **13.31 µs** | 13.00–13.47 µs | ~75,100 / s |

### AMD EPYC 7713 Zen 3 (`x86_64`, Linux, vs portable Rust `fips203 0.4.3`)

Measured on the same host (Linode `g6-dedicated-8`); Rust `fips203 0.4.3` compiled with `--release` and `RUSTFLAGS="-C target-cpu=native"`. Both implementations are portable safe code compiled through LLVM without hand-written AVX2 assembly (unlike assembly-accelerated libraries such as `libcrux` or `pqclean`).

| Operation | `ml-kem-blood` (median, range) | Rust `fips203 0.4.3` (median, range) | Speedup |
|---|---:|---:|---:|
| KeyGen | **22.92 µs** (21.90–24.99) | 54.01 µs (53.97–54.16) | **2.36×** |
| Encaps | **26.53 µs** (25.89–27.73) | 57.11 µs (56.98–57.22) | **2.15×** |
| Decaps | **32.40 µs** (31.88–36.88) | 75.44 µs (75.39–75.53) | **2.33×** |

## License

MIT — Copyright (c) 2026 Wavey AI. See [LICENSE](LICENSE).
