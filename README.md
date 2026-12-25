# HB-ILAP reference implementation and experiments

Run `sh run_all.sh` to reproduce the tables and figures. Timings depend on the machine, so expect Tables 5 to 7 to shift slightly.

| Folder | Content |
|---|---|
| `hbilap/` | Protocol, baselines, certified batch ledger, reputation |
| `experiments/` | Attack suite, benchmarks, device-cost model, simulator, figures |
| `formal/` | Tamarin models. `tier.spthy -D=NOBIND` is the deliberately weakened variant |
| `mcu/` | SHA-256 instruction count on an emulated Cortex-M4, and the pqm4 benchmark tables used |
| `results/` | Raw results behind the manuscript |

The instruction count was obtained with
`arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -O3 -nostdlib -T mcu/l.ld mcu/sha.c -o sha.elf -lgcc -lc` and
`qemu-system-arm -M mps2-an386 -icount shift=0 -nographic -semihosting -kernel sha.elf`
(second output line: timer ticks of 40 ns for 10,000 compressions, one instruction per ns).

Tamarin 1.10.0 was run with Maude 3.2, which Tamarin does not list as a supported version, although all 55 of its
unification self-tests passed. Please repeat the proofs with a listed version (for example 3.4) before publication.

This is research code. It has not been hardened against side channels and must not be deployed.

## Changes in v1.1.0

- The device now refuses to resume beyond `r_max` chain positions. In earlier versions only the gateway enforced a
  limit, so a thief of the chain key could pose as the gateway for an unlimited number of sessions.
- Ablations now remove one defence at a time, and the revocation test uses a revoked record.
- The simulator has an additional baseline: batched, signed post-quantum authentication with PSK-KEM resumption.
