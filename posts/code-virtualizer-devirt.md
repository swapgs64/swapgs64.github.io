# Devirtualizing Code Virtualizer 4

## 1. First Look in IDA: A 2 MB Wrapper Around One Function

Running `CodeVirtualizerEagleBlack.exe` takes almost three seconds (`~2,830 ms`) to compute a single 32-bit integer and block on `std::cin.get()`:

```text
Input  = 0x5a17c3e9
Result = 0x3a051072
```

For a console binary that prints two lines, `2,086,912` bytes (`2,038.0 KiB`) on disk and `SizeOfImage = 0x6BE000` (`6,904 KiB` / `6.74 MiB`) in memory stand out. Opening the PE header shows five normal MSVC sections (`.text`, `.rdata`, `.data`, `.pdata`, `.rsrc`) followed by five sections appended by Oreans Code Virtualizer:

- `.rtdat` (`0x14000A000`, `VSize 0x0F0000`, `RawSize 0x050000`, `RW-`): runtime tables and VM thread contexts.
- `.rtcod` (`0x1400FA000`, `VSize 0x41A000`, **`RawSize 0x000000`**, `R-X`): `4.10 MiB` (`4,300,800` B) of executable virtual space that does not exist on disk at all.
- `.ehx` (`0x140514000`, `0x1DC` bytes, `R--`): replaces `IMAGE_DIRECTORY_ENTRY_EXCEPTION` (`RVA 0x514010`), leaving the original `.pdata` (`0x140007000`) orphaned on disk.
- `.rtreloc` (`0x140515000`, `0xB88` bytes, `R--`): replaces `IMAGE_DIRECTORY_ENTRY_BASERELOC` with `1,132` `IMAGE_REL_BASED_DIR64` entries across `69` blocks.
- `.cvc1` (`0x140516000`, `VSize 0x1A7F80`, `RawSize 0x1A8000`, `R-X`): runtime loader, encrypted call-site metadata, four compressed streams, and a `0x3F80`-byte scratch buffer (`unk_1406BA000`).

Inside `.text` (`0x140001000..0x1400038D9`), most of the binary is untouched native MSVC code. `sub_140002780` (`main`) passes `0x5A17C3E9` in `ECX` to `sub_140001030`, prints the input and return value using `sub_140001000` (inlined `std::hex`) and `sub_140002880`, and pauses on `std::istream::get(std::cin)`:

```asm
sub_140002780 proc near
  0x140002780: 40 53                 push    rbx
  0x140002782: 48 83 EC 20           sub     rsp, 20h
  0x140002786: B9 E9 C3 17 5A        mov     ecx, 5A17C3E9h
  0x14000278B: E8 A0 E8 FF FF        call    sub_140001030
  0x140002790: 48 8B 0D F1 18 00 00  mov     rcx, cs:__imp_std_cout
  0x140002797: 48 8D 15 62 E8 FF FF  lea     rdx, sub_140001000     ; std::hex
  0x14000279E: 8B D8                 mov     ebx, eax
  ...
  0x1400027FB: 48 8B 0D C6 18 00 00  mov     rcx, cs:__imp_std_cin
  0x140002802: FF 15 78 18 00 00     call    cs:__imp_istream_get
  0x140002808: 33 C0                 xor     eax, eax
  0x14000280A: 48 83 C4 20           add     rsp, 20h
  0x14000280E: 5B                    pop     rbx
  0x14000280F: C3                    retn
sub_140002780 endp
```

Right above `sub_140001030` sits a tiny unvirtualized helper, `sub_140001020`, that shows how the binary was built:

```asm
sub_140001020 proc near
  0x140001020: 89 4C 24 08     mov     [rsp+arg_0], ecx
  0x140001024: 8B 44 24 08     mov     eax, [rsp+arg_0]
  0x140001028: 35 F2 80 00 00  xor     eax, 80F2h
  0x14000102D: C3              retn
sub_140001020 endp
```

That pointless spill-and-reload of `ECX` through `[rsp+8]` is classic MSVC `/Od` code generation. That detail looks minor, but it later becomes the key to breaking the VM.

Only two sites in `.text` are virtualized: `start` (`0x140002CF0`) and `sub_140001030` (`0x140001030`, original `RUNTIME_FUNCTION` span `0x140001030..0x140002774` [`0x1744` B] plus 12 B alignment padding through `0x14000277F` [`0x1750` B total up to `main` at `0x140002780`], overwritten from `0x14000103A` onward with `5,958` bytes of random garbage). Both begin with the exact same 10-byte stub — a call into `.cvc1` followed by a jump into the still-unmapped `.rtcod`:

```asm
start:
  0x140002CF0: E8 0B 33 51 00  call    sub_140516000
  0x140002CF5: E9 66 B1 4A 00  jmp     loc_1404ADE60
  0x140002CFA: 0F 1F 84 00 00 00 00 00  nop dword ptr [rax+rax+00000000h]

sub_140001030:
  0x140001030: E8 CB 4F 51 00  call    sub_140516000
  0x140001035: E9 96 CE 4A 00  jmp     loc_1404ADED0
```

Because `.rtcod` is empty on disk, we cannot even look at `loc_1404ADE60` or `loc_1404ADED0` until `.cvc1` unpacks them.

---

## 2. Why Inline Hooking `sub_140001030` Fails (`.cvc1` & LZMA Internals)

The first approach against a packed function is to hook `sub_140001030` (or `sub_140516000`) at runtime with an inline trampoline (`E9` / `FF 25`) or software breakpoint (`CC`) to log arguments and inspect the unpacked `.rtcod` pages as soon as `sub_140516000` returns. Doing that terminates the process with an unhandled `STATUS_BREAKPOINT` (`int 3`) inside `sub_140516000`.

Reversing `.cvc1` (`0x140516000..0x14051A76A`, 45 functions) explains why inline hooks fail and shows how Oreans packs a `4.10 MiB` VM runtime into `1.62 MiB` with zero IAT imports and zero heap allocations.

```mermaid
flowchart TB
    S(["`**Call site**
start 0x140002CF0
sub_140001030`"])

    subgraph GATE["Entry gate"]
        W("`**sub_140516000**
XSAVE / FXSAVE64`")
        H("`**sub_140518FC0**
unk_14051B000 tag 0x4B33FA12
+ thread lock`")
        B("`**sub_14051A2A0**
Weyl + Stafford32
site decrypt`")
        V("`**sub_14051A0FC**
live E8 + E9 byte check`")
    end

    X(["`**int 3**
STATUS_BREAKPOINT`"])

    subgraph UNP["Resolve and unpack"]
        N("`**sub_140518C70 / sub_140518D60**
PEB ntdll, FNV-1a`")
        U("`**sub_140519EE8**
4-chunk unpack
+ NtProtectVirtualMemory`")
        Z("`**sub_140518814 → sub_140516BCC**
in-place LZMA`")
        F("`**sub_140519E60**
+ NtFlushInstructionCache`")
    end

    R(["`**.rtcod**
loc_1404ADE60 / loc_1404ADED0`"])

    S --> W
    W --> H
    H --> B
    B --> V
    V --> N
    V -. "check fails" .-> X
    N --> U
    U --> Z
    Z --> F
    F --> R

    class S,R green
    class W,H,B,V blue
    class N,U,Z,F blue
    class X red
    style GATE fill:#111519,stroke:#2a323a,stroke-width:1px,color:#7e8a93
    style UNP fill:#111519,stroke:#2a323a,stroke-width:1px,color:#7e8a93
    classDef blue fill:#1b2127,stroke:#4a5560,stroke-width:1px,color:#e8ebe6
    classDef purple fill:#1b2127,stroke:#4a5560,stroke-width:1px,color:#e8ebe6
    classDef teal fill:#1b2127,stroke:#4a5560,stroke-width:1px,color:#e8ebe6
    classDef slate fill:#1b2127,stroke:#2a323a,stroke-width:1px,color:#7e8a93
    classDef amber fill:#1b2127,stroke:#e3ef55,stroke-width:1.2px,color:#e3ef55
    classDef green fill:#1b2127,stroke:#9fd9b5,stroke-width:1.2px,color:#9fd9b5
    classDef red fill:#1b2127,stroke:#ff9a92,stroke-width:1.2px,color:#ff9a92
    linkStyle default stroke:#9aa5ae,stroke-width:1.2px
```

### 2.1 Master Header (`unk_14051B000`), Integrity Tag, and Thread Gate

`sub_140516000` (`0x140516000`, size `0x12D`) preserves `RFLAGS`, volatile GPRs, and full vector state (`cpuid` leaf `1` `OSXSAVE` -> `xgetbv` + leaf `0Dh` -> `_xsave`, fallback `_fxsave64`), then calls `sub_140518FC0(ImageBase, &unk_14051B000, 0, 0, &caller_retaddr)`. Any `0` return from `sub_140518FC0` drops straight into `int 3`.

`unk_14051B000` is a 64-byte header pinning down the entire unpacker layout:

```text
0x14051B000:  59 E0 D8 2D  04 00 40 00  00 00 00 00  00 E0 6B 00
0x14051B010:  00 00 00 40  01 00 00 00  04 00 00 00  00 00 00 00
0x14051B020:  40 B0 51 00  C0 B0 51 00  00 A0 6B 00  80 3F 00 00
0x14051B030:  00 60 51 00  80 7F 1A 00  01 00 00 00  12 FA 33 4B
```

- `+0x00`: `hdr_seed = 0x2DD8E059`; `+0x04/+0x06`: format version `4`, `64`-bit target (`0x0040`).
- `+0x08` (`dword_14051B008`): atomic unpack state (`0` cold, `1` unpacking, `2` unpacked, `3` corrupt), transitioned with `lock cmpxchg` so concurrent threads spin until state hits `2`.
- `+0x0C`: `SizeOfImage = 0x006BE000`; `+0x10`: preferred `ImageBase = 0x140000000`.
- `+0x18/+0x1C`: `chunk_count = 4`, `reloc_count = 0`; `+0x20/+0x24`: chunk table `0x51B040` (`unk_14051B040`) and call-site table `0x51B0C0` (`unk_14051B0C0`).
- `+0x28/+0x2C`: LZMA probability scratch page `0x6BA000` (`unk_1406BA000`), exact size `0x3F80` (`16,256` bytes).
- `+0x30/+0x34`: `.cvc1` bounds (`0x516000`, `0x1A7F80`), used to reject any call site overlapping `.cvc1`.
- `+0x3C`: `hdr_tag = 0x4B33FA12`, verified on every call inside `sub_140518FC0` (`0x14051903D..0x140519075`) using the Murmur3/Stafford32 finalizer (`0x7FEB352D`, `0x846CA68B`) over `hdr_seed ^ ror32(hdr_rva, 21) ^ 0xA7D39E51`:

```asm
0x14051903D: mov     r8d, ebx                ; rbx = &unk_14051B000
0x140519040: sub     r8d, edi                ; r8d = hdr_rva (0x51B000)
0x140519043: mov     ecx, r8d
0x140519046: ror     ecx, 15h
0x140519049: xor     ecx, [rdx]              ; ^ 0x2DD8E059
0x14051904B: xor     ecx, 0A7D39E51h
0x140519051: mov     eax, ecx
0x140519053: shr     eax, 10h
0x140519056: xor     eax, ecx
0x140519058: imul    ecx, eax, 7FEB352Dh
0x14051905E: mov     eax, ecx
0x140519060: shr     eax, 0Fh
0x140519063: xor     eax, ecx
0x140519065: imul    ecx, eax, 846CA68Bh
0x14051906B: mov     eax, ecx
0x14051906D: shr     eax, 10h
0x140519070: xor     eax, ecx
0x140519072: cmp     [rdx+3Ch], eax          ; == 0x4B33FA12
0x140519075: jnz     loc_140519679
```

### 2.2 Why the Crash Happens: Encrypted Call-Site Verification (`unk_14051B0C0` -> `sub_14051A2A0` -> `sub_14051A0FC`)

Even after `.rtcod` is unpacked (`dword_14051B008 == 2`), `sub_140518FC0` still inspects the caller on every hit. It takes the return address pushed by `call sub_140516000`, computes `caller_rva = (*retaddr_slot - ImageBase) - 5` (`0x1030` or `0x2CF0`), and verifies it against the encrypted table at `unk_14051B0C0`:

```text
0x14051B0C0 (hdr):   02 00 00 00  20 34 0D AC
0x14051B0C8 (rec 0): 9A C4 CF B2  62 69 4A D6  6C FE AD C0  65 91 FF B5
                     2E 8A EC FE  F0 89 B8 6F  FC E1 AA 10  37 DA 4A F2
0x14051B0E8 (rec 1): B6 2D 40 99  F6 BB D7 3D  92 BF 86 F0  0D 83 FE 8B
                     23 16 0B 27  67 F0 C1 2C  C6 D8 8A 4E  33 D8 49 AD
```

First, `sub_14051A598` validates the table header (`count = 2`, MAC `0xAC0D3420 == mix32(count ^ hdr_seed ^ ror32(hdr_rva, 25) ^ ror32(table_rva, 15) ^ 0x6C8E9CF5)`). Next, `sub_140518FC0` binary-searches the sorted records by decrypting each 32-byte probe onto the stack in `sub_14051A2A0` without ever writing plaintext back to `.cvc1`.

`sub_14051A2A0` derives a per-record Weyl key `k = hdr_seed ^ (idx * 0x9E3779B9)` and XORs words `w[0..7]` with `mix32(k ^ C_i)` using distinct domain constants (`0xD1B54A35`, `0x545E805E`, `0xDA62DEE3`, `0x40761574`, `(0x17AF29AC - i * 0x7A143595) ^ 0xD1B54A35` for the 12-byte stub payload, and `0x78C7C2D8` for the MAC checked by `sub_14051A46C`). Running the cipher offline yields both protected call sites:

- Record `0` (`0x14051B0C8`): `site_rva = 0x1030`, `jmp_len = 5`, `flags = 0x0D`, `mode = 0`, `expected_stub = E9 9B CE 4A 00` -> `0x1404ADED0`.
- Record `1` (`0x14051B0E8`): `site_rva = 0x2CF0`, `jmp_len = 5`, `flags = 0x0D`, `mode = 0`, `expected_stub = E9 6B B1 4A 00` -> `0x1404ADE60`.

Finally, `sub_14051A0FC` reads the **live bytes in `.text`** at `ImageBase + site_rva`. In `mode == 0` (used here; `mode == 1` also exists for 5-byte `E8`-only stubs where `sub_140518FC0` rewrites `*retaddr_slot` on the stack to jump straight to `.rtcod`), it enforces that byte `+0` is `E8` targeting `sub_140516000`, byte `+5` is `E9`, and `rel32_live == rel32_expected - 5`. Any `E9`, `FF 25`, or `CC` written onto `0x140001030` or `0x140002CF0` fails `sub_14051A0FC` and trips `__debugbreak()`.

### 2.3 IAT-Free `ntdll.dll` Resolution and Zero-Allocation 4-Chunk LZMA Unpacking

On cold entry (`dword_14051B008 == 0`), `sub_140519A44` validates all header bounds, non-overlapping chunk targets, and both call-site records before touching memory protections. Because `sub_140516000` passes null API pointers (`a3 = 0, a4 = 0`), `sub_1405196C8` invokes `sub_140518A58`:

1. `sub_140518C70` walks `PEB->Ldr->InMemoryOrderModuleList` (capped at 128 modules) and calls `sub_140518B0C`, which checks `BaseDllName.Length == 18` bytes (`9` UTF-16LE chars) and case-folds ASCII letters to locate `ntdll.dll`.
2. `sub_140518D60` walks `ntdll.dll`'s export table, discards forwarded exports (`func_rva` inside `[ExportRVA, ExportRVA + ExportSize)`), and hashes each export name in `sub_140518CE8` with **32-bit FNV-1a** (`basis = 0x811C9DC5`, `prime = 0x01000193`) to resolve `NtProtectVirtualMemory` (`0xBD799926`, len `22`) and `NtFlushInstructionCache` (`0x24F8DD09`, len `23`).

`sub_14051A080` flips `unk_1406BA000` (`0x3F80` bytes) to `PAGE_READWRITE`, and `sub_140519EE8` iterates the four 32-byte chunk descriptors at `unk_14051B040` (`dest_rva`, `dest_vsize`, `unpacked_size`, `src_rva`, `packed_size`, `flags = 0x05`, `hdr_tag = 0x0D`, `reserved = 0` — where `flags` bit `1` selects raw `memcpy` bypass and bit `2` enables post-unpack `NtFlushInstructionCache`):

| Chunk | `.rtcod` Dest VA | Unpacked Size | `.cvc1` Src VA | Packed Size | Ratio | 14-Byte Stream Header | Unpacked Contents |
|---:|---:|---:|---:|---:|---:|---|---|
| `0` | `0x1400FA000` | `1,073,152` B (`0x106000`) | `0x14051B110` | `357,156` B (`0x57324`) | `33.28%` (`3.00x`) | `00 5D 00 00 80 00 00 60 10 00 00 00 00 00` | All `774` Inner handlers + start of Outer stubs |
| `1` | `0x140200000` | `1,077,248` B (`0x107000`) | `0x140572440` | `398,597` B (`0x61505`) | `37.00%` (`2.70x`) | `00 5D 00 00 80 00 00 70 10 00 00 00 00 00` | Outer handler stubs & Inner bytecode |
| `2` | `0x140307000` | `1,073,152` B (`0x106000`) | `0x1405D3950` | `414,741` B (`0x65415`) | `38.65%` (`2.59x`) | `00 5D 00 00 80 00 00 60 10 00 00 00 00 00` | Outer handler stubs & Inner bytecode |
| `3` | `0x14040D000` | `1,077,248` B (`0x107000`) | `0x140638D70` | `527,994` B (`0x80E7A`) | `49.01%` (`2.04x`) | `00 5D 00 00 80 00 00 70 10 00 00 00 00 00` | Inner bytecode, pool gates, Outer bytecode |

Three details of `sub_140518814` -> `sub_140518990` -> `sub_140516BCC` stand out:

1. **14-Byte Stream Framing:** Unlike standard 13-byte `.lzma` files, every chunk starts with a `0x00` method/version byte (`*a1 == 0` verified in `sub_140518990`), followed at `+1..+5` by 5-byte LZMA properties (`0x5D` decoded via `0x38E38E39` `/9` and `0xCCCCCCCD` `/5` in `sub_140516310` to `lc = 3, lp = 0, pb = 2`, `dictSize = 0x00800000`) and at `+6..+13` by the 64-bit unpacked size (rejecting `high32 != 0`). Compressed bitstream bytes start at `src + 14`.
2. **Zero Heap Allocations:** `sub_140518990` sizes the 16-bit probability table as `1984 + (768 << (lc + lp))` = `8,128` entries = **`16,256` bytes (`0x3F80`)** — matching `unk_14051B000[+0x2C]` to the exact byte. `sub_140518814` initializes a stack-resident `CLzmaDec` pointing `probs` at `unk_1406BA000`, `probs_1664` at `unk_1406BA000 + 3328`, and `dic` directly at the `.rtcod` destination page. `.rtcod` itself acts as the LZMA output dictionary.
3. **In-Place Range Decoding & Protection Restore:** `sub_14051655C` resets all `8,128` probabilities to `0x400`, and `sub_140516BCC` (`LzmaDec_DecodeReal`, `5,278` bytes, `kTopValue = 0x01000000`, `kBitModelTotal = 0x800`, 12-state literal/match/rep machine) decodes all `1,698,488` bytes into `4,300,800` bytes (`39.49%` / `2.53x`). Chunk 0 achieves `3.00x` because the `774` Inner handlers repeat identical cache-check and dispatch templates; Chunk 3 drops to `2.04x` because it holds encrypted Outer bytecode and random inter-handler padding. After `sub_140519E60` applies any `HIGHLOW`/`DIR64` fixups (`0` here), `sub_140519EE8` restores `PAGE_EXECUTE_READ`, calls `NtFlushInstructionCache(-1)`, and atomically sets `dword_14051B008 = 2`.

**The Passive Bypass:** Once `.cvc1` was understood, bypassing its caller checks was unnecessary. Launching `CodeVirtualizerEagleBlack.exe` with `stdin` left open causes it to unpack `.rtcod`, run `sub_140001030(0x5A17C3E9)`, flush `Result = 0x3a051072`, release all VM spinlocks (`dword_140010170 == 0`, `dword_14003125C == 0`), and block inside `std::istream::get(std::cin)`. Reading all `1,726` pages (`0x6BE000` bytes) via `ReadProcessMemory` gives an unpacked image without modifying any code byte.

---

## 3. Opening `.rtcod`: The Dual-Layer `EAGLE64` (Black) VM

With `.rtcod` dumped and loaded into IDA, the expected next step is to find the handler table, classify the ~30 handlers, and lift the bytecode.

Inspecting `.rtdat` (`0x14000A000..0x1400FA000`) and all `1,132` `DIR64` entries in `.rtreloc` breaks that assumption. There is not one handler table — there are **two**, paired with **two separate 32-page thread-context pools**:

- **Outer Table (`off_14000E000..0x14000E490`):** `146` qword slots (`144` populated across `0x1401C4298..0x1403EBEEC`, `2` null at indices `0x26, 0x27`), backed by **32 × 4 KB Outer `VM_CTX` pages** (`unk_140010000..unk_14002F000`) whose base pointer sits at `qword_140030000`.
- **Inner Table (`off_14000E490..0x14000FD28`):** `787` qword slots (**`774` unique handlers** spanning `0x140133480..0x1401BC4DA`, `13` null slots), backed by **32 × 4 KB Inner `VM_CTX` pages** (`unk_140031000..unk_140050000`) whose base pointer sits at `qword_140051000`.

Jumping to any handler in `off_14000E000` — say `op=0x65` (`sub_1402CF810`) — shows why `sub_140001030` takes `2.83 s` to execute: **every single one of the `144` Outer handlers is itself virtualized inside the Inner `EAGLE64` VM**. `sub_1402CF810` does zero arithmetic; it simply pushes inner init opcode `0x33`, pushes its own inner bytecode offset (`0x266280` -> `0x140360280`, `126 KB` of inner bytecode), and jumps to `sub_1401C0338` -> `loc_1404AFF06`. Executing one 25-byte Outer instruction retires up to `5,094` Inner handler dispatches (~80,000 x86-64 instructions).

```mermaid
flowchart TB
    subgraph OUTER["Outer VM layer"]
        E("`**sub_140001030 → loc_1404ADED0**
73-insn GPR spill`")
        G1("`**Outer gate** loc_1404D51EF
qword_140030000, +0x1000 stride
lock cmpxchg [rbp+170h]`")
        OT("`**Outer table** off_14000E000
144 handlers, RBP = 0x140010000`")
        OH("`**Outer stub** (e.g. sub_1402CF810)
push 33h; push inner_rva
jmp sub_1401C0338`")
    end

    subgraph INNER["Inner VM layer"]
        G2("`**Inner gate** loc_1404AFF06
qword_140051000, +0x1000 stride
lock cmpxchg [rbp+25Ch]`")
        subgraph LOOP["Micro-instruction loop"]
            D1("`**1 · DECODE_A** 0x1FB..0x202
rolling key + cache lookup`")
            D2("`**2 · DECODE_B** 0x203..0x20E
buffer second operand`")
            EX("`**3 · MICRO_ALU** 0x21C..0x221
8/16/32/64-bit op + pushfq`")
            CM("`**4 · COMMIT** 0x1AF..0x1C4
lazy slot crypt and store`")
        end
        IX("`**Inner exit**
sub_140195BCD / sub_1401642E2
flush ways 0/1, lock sub [rbp+25Ch], 1`")
    end

    E --> G1
    G1 --> OT
    OT --> OH
    OH --> G2
    G2 --> D1
    D1 --> D2
    D2 --> EX
    EX --> CM
    CM -->|"next micro-op"| D1
    CM --> IX
    IX -->|"return to Outer"| OT

    class E,G1,OT,OH blue
    class G2,IX amber
    class D1,D2 purple
    class EX teal
    class CM green
    style OUTER fill:#111519,stroke:#2a323a,stroke-width:1px,color:#7e8a93
    style INNER fill:#111519,stroke:#2a323a,stroke-width:1px,color:#7e8a93
    style LOOP fill:#111519,stroke:#2a323a,stroke-width:1px,color:#7e8a93
    classDef blue fill:#1b2127,stroke:#4a5560,stroke-width:1px,color:#e8ebe6
    classDef purple fill:#1b2127,stroke:#4a5560,stroke-width:1px,color:#e8ebe6
    classDef teal fill:#1b2127,stroke:#4a5560,stroke-width:1px,color:#e8ebe6
    classDef slate fill:#1b2127,stroke:#2a323a,stroke-width:1px,color:#7e8a93
    classDef amber fill:#1b2127,stroke:#e3ef55,stroke-width:1.2px,color:#e3ef55
    classDef green fill:#1b2127,stroke:#9fd9b5,stroke-width:1.2px,color:#9fd9b5
    classDef red fill:#1b2127,stroke:#ff9a92,stroke-width:1.2px,color:#ff9a92
    linkStyle default stroke:#9aa5ae,stroke-width:1.2px
```

### 3.1 Lock-Free Context Pools Without OS TLS

Neither VM calls `TlsGetValue` or `HeapAlloc`. `.rtreloc` pre-relocates three qwords inside every single one of the `64` cold `VM_CTX` pages (`+0x160`, `+0x178` `.rtcod`, `+0x200` `off_14000E000` for Outer pages; `+0x188` `.rtcod`, `+0x218` `off_14000E490`, `+0x260` for Inner pages) plus the two pool base pointers (`qword_140030000` and `qword_140051000`, `1` relocation each). Both entry gates compute `ImageBase` position-independently (`0x1404AFF3F`: `call $+5; mov r15, [rsp]; add rsp, 8; sub r15, 4AFF44h`), step `rbp` in `+0x1000` strides across the 32 contiguous pages, and claim the first free page atomically:

```asm
; Outer gate @ 0x1404D5224 (rbx = 170h, eax = 0, ecx = 1)
0x1404D5224: lock cmpxchg dword ptr [rbx+rbp], ecx
0x1404D5229: jz      loc_1404D539B
0x1404D522F: push    r12
0x1404D5231: jmp     loc_1404D558C   ; advance rbp += 1000h

; Inner gate @ 0x1404B0195 (rbx = 25Ch, eax = 0, ecx = 1)
0x1404B0195: lock cmpxchg dword ptr [rbx+rbp], ecx
0x1404B019A: jz      loc_1404B0288
0x1404B01A0: jmp     loc_1404AFFC6   ; advance rbp += 1000h
```

Both gates pad control flow with dead stack overwrites (`mov [rsp], rsi; mov [rsp], r10; mov [rsp], r8; mov [rsp], rdi`) and MBA identity blocks (`mov rdx, 1; neg rdx; sub rbx, rdx; mov r12, 1; not r12; add rbx, r12; inc rbx`). On exit, `op=0x7C` (`sub_1403EBEEC`) clears `[rbp+170h]` and `sub_1401642E2` executes `lock sub dword ptr [rbp+25Ch], 1`.

### 3.2 Inside the Inner Micro-VM: Direct Threading, Rolling Offsets, Dynamic Width ALU, and 2-Way Lazy Slot Encryption

Once inside `0x140031000`, the Inner VM runs without any central loop. Every one of the `774` handlers reads the next 16-bit handler index (`[inner_VIP+2]`) and signed 32-bit `inner_VIP` delta (`[inner_VIP+4]` or `[inner_VIP+5]`), advances `[rbp+260h]`, mixes dead `and`/`or`/`xor` operations on unused registers, and jumps via `jmp reg` (`sub_14013A311` at `0x14013A340..0x14013A375`).

Following an Inner bytecode stream (`692` inner dispatches for `op=0x00`; `5,094` for `op=0x65`) shows a fixed 3-handler init (`0x33 -> 0x18 -> 0x13`) followed by repeating 4-step micro-instructions:

1. **`DECODE_A` (`0x1FB..0x202`, e.g., `sub_1401893AC`)** and **`DECODE_B` (`0x203..0x20E`)**: Each handler mutates a rolling 32-bit inner offset key at `[rbp+254h]` (`if (key & 2) key ^= 0x60932782; key |= 0x87F53A57`), XORs the 16-bit virtual register offset fetched from `[inner_VIP]` against `[rbp+254h]`, checks the 2-way lazy encryption cache, extracts sub-registers (`AL/AH/AX/EAX/RAX`) via `ror rdi, cl` (`cl = (off & 7) * 8`), and writes the bus-encrypted operand into `[rbp+238h]` (Operand A) or `[rbp+1B8h]` (Operand B).
2. **`MICRO_ALU` (`0x21C..0x221` & `0x000` at `0x140133480`)**: Unmasks both operand registers with per-edge additive keys, branches on `[rbp+1A0h]` (`0=8b, 1=16b, 2=32b, 3=64b`) to run the native x86-64 instruction, captures hardware `RFLAGS` via `pushfq; pop r14`, and re-masks the result into `[rbp+160h]` (`0x140133571`: `add rax, 5825DED4h`).
3. **`COMMIT` (`0x1AF..0x1C4`, e.g., `sub_14017C91F`)**: Flushes conflicting cache ways and commits the result back into Inner `VM_CTX` or Outer memory.

The main anti-analysis mechanism inside the Inner VM is its **2-Way Lazy Slot Encryption Cache**, inlined across `1,897` check sites in `0x140133480..0x1401BC4DA`. Rather than encrypting all virtual registers in `[rbp+0x00..0x15F]` on every step, `EAGLE64` keeps up to **two recently written 8-byte slots encrypted in RAM** and tracks them in two descriptor triples: **Way 0** (`tag = [rbp+253h]`, `slot = [rbp+180h]`, `k32 = [rbp+228h]`) and **Way 1** (`tag = [rbp+1A9h]`, `slot = [rbp+1A4h]`, `k32 = [rbp+20Ch]`):

```mermaid
flowchart LR
    subgraph WR["Write path"]
        W("`**COMMIT write** to [rbp+slot]
0x140140BD3`")
        E0("`**Mode 0**
ct = pt - k64`")
        E1("`**Mode 1**
ct = rol64(pt - k64, 0xD7)`")
        ST("`Store ct → [rbp+slot]
tag Way 0/1 (slot, k32, mode)`")
    end

    subgraph RDP["Read path"]
        RD("`**DECODE read** [rbp+slot]
sub_1401893AC`")
        D0("`**Mode 0**
pt = [rbp+slot] + k64`")
        D1("`**Mode 1**
pt = ror64([rbp+slot], 0xD7) + k64`")
        DM("`**Miss** (Way == 0xFF)
pt = [rbp+slot], plaintext RAM`")
    end

    FL("`**Flush**
0x140133698 / sub_140195BCD
decrypt to RAM, tag = 0xFF`")

    W --> E0
    W --> E1
    E0 --> ST
    E1 --> ST
    ST --> RD
    RD -->|"hit Way 0/1"| D0
    RD -->|"hit Way 0/1"| D1
    RD --> DM
    ST -->|"eviction / inner exit"| FL

    class W,ST blue
    class E0,E1 purple
    class RD blue
    class D0,D1 green
    class DM slate
    class FL amber
    style WR fill:#111519,stroke:#2a323a,stroke-width:1px,color:#7e8a93
    style RDP fill:#111519,stroke:#2a323a,stroke-width:1px,color:#7e8a93
    classDef blue fill:#1b2127,stroke:#4a5560,stroke-width:1px,color:#e8ebe6
    classDef purple fill:#1b2127,stroke:#4a5560,stroke-width:1px,color:#e8ebe6
    classDef teal fill:#1b2127,stroke:#4a5560,stroke-width:1px,color:#e8ebe6
    classDef slate fill:#1b2127,stroke:#2a323a,stroke-width:1px,color:#7e8a93
    classDef amber fill:#1b2127,stroke:#e3ef55,stroke-width:1.2px,color:#e3ef55
    classDef green fill:#1b2127,stroke:#9fd9b5,stroke-width:1.2px,color:#9fd9b5
    classDef red fill:#1b2127,stroke:#ff9a92,stroke-width:1.2px,color:#ff9a92
    linkStyle default stroke:#9aa5ae,stroke-width:1.2px
```

On write (`0x140140BD3..0x140140C28`), the handler broadcasts a 32-bit key to `k64 = (k32 << 32) | k32`, applies Mode 0 (`sub rax, r9`) or Mode 1 (`sub rax, r9; rol rax, 0D7h` — `0xD7 & 0x3F = 23` bits left), stores ciphertext at `[rbp+slot]`, and updates Way 0 or Way 1. On any subsequent read (`sub_1401893AC` at `0x14018953A`) or cache eviction (`0x140133698` / `sub_140195BCD`), a matching way executes the exact inverse (`ror rdi, 0D7h; add rdi, k64` for Mode 1; `add rdi, k64` for Mode 0), while a cache miss reads `[rbp+slot]` directly as plaintext:

```asm
; Encrypt-on-write (Mode 1) @ 0x140140BDB
0x140140BDB: sub    rax, r9                  ; pt - k64
0x140140BDE: rol    rax, 0D7h                ; rol64(..., 23)
0x140140BE2: mov    [r13], rax
...
0x140140C1A: mov    [rbp+180h], cx           ; Way 0 slot_off
0x140140C21: mov    [rbp+228h], r9d          ; Way 0 key32

; Exact inverse on read (Mode 1) inside sub_1401893AC @ 0x14018953A
0x14018953A: ror    rdi, 0D7h                ; undo rol64(..., 23)
0x14018953E: mov    r10d, [rbp+228h]
0x140189545: mov    r9d, r10d
0x14018954E: shl    r9, 20h
0x140189559: or     r10, r9                  ; k64 = (k32 << 32) | k32
0x14018955C: add    rdi, r10                 ; undo - k64 -> plaintext
...
0x1401895E0: ror    rdi, cl                  ; extract byte/word lane
0x1401895E3: sub    rdi, -6C5360FDh          ; mask onto Operand A bus [rbp+238h]
0x1401895EA: mov    [rbp+238h], rdi
```

---

## 4. Why Standard Devirtualization Approaches Failed, and What Worked

Understanding the dual-layer architecture explained why our first three devirtualization attempts failed before we found the approach that recovered `sub_140001030` in under 30 seconds:

### 4.1 Three Approaches That Failed

1. **Failed Approach #1 — Static Indirect-Jump Lifting:** Pointing a static IR lifter at even the simplest Outer handler (`op=0x00` `sub_1401C4298` or `op=0x65` `sub_1402CF810`) stalled inside `off_14000E490`. Every Inner handler computes its next jump target from `[rbp+260h]` (`inner_VIP`), while virtual register offsets depend on the rolling key `[rbp+254h]` and slot encryption depends on the runtime state of Cache Ways 0 and 1. Without concrete state, static path forking grows exponentially before finishing a single Outer instruction.
2. **Failed Approach #2 — Monolithic Symbolic Execution + SMT Simplification:** Next, we tried executing from `loc_1404ADED0` with `v_RCX` (`ctx+0x20`) marked symbolic and letting an SMT solver collapse the resulting `v_RAX` expression. That failed on `BB_INIT` before the first loop started. A single Outer instruction runs up to `5,094` Inner handlers (~80,000 x86-64 instructions), layering rolling-key mutations, `rol/ror 0xD7` cache rotations, dead-register masks, and MBA identities into multi-megabyte ASTs that hang SMT simplification.
3. **Failed Approach #3 — Full-Trace Emulation with Unfiltered Memory Hooks:** Dropping symbolic execution for concrete emulation also failed for two reasons. First, emulating all `~1.8 billion` x86-64 instructions of a single `sub_140001030` call in Unicorn runs ~1,000× slower than native hardware (~45 minutes per input). Second, attaching an unfiltered read/write memory hook fires ~50 million times on Inner `VM_CTX` (`0x140031000`) and Outer `VM_CTX` (`0x140010000`) traffic, burying the actual program data.

### 4.2 The Working Approach: Two Architectural Cut Points

Instead of analyzing `774` Inner handlers or `1.8 billion` instructions, we used two structural properties identified earlier:

1. **Cut #1 — Native-Speed Pointer-Table Tracing at `off_14000E000`:** Every Outer instruction dispatches through a writable 64-bit function pointer in `.rtdat` (`off_14000E000..0x14000E490`). Mapping our passive dump via `VirtualAlloc`, overwriting those `144` pointers with 160-byte ring-buffer logging stubs, and calling `loc_1404ADED0` directly touches zero code bytes and executes at **native CPU speed (`2.83 s`)**. That single run dumped the entire `25,756`-dispatch Outer trace and showed how small the underlying program is: only `2,859` unique Outer `VIP`s (`0x1404B352C..0x1404C4D44`), **28 active Outer opcodes**, **3 loops**, and **7 data-dependent `if/else` diamonds** (the other `26` conditional branches in the trace were always-taken `+175 / +191 / +207`-byte zero-shift guards emitted for inlined `n ? rot(v, n) : v`).
2. **Cut #2 — Exploiting the Plaintext `/Od` Stack Frame (`[rsp+0x00..0x360]`):** Recall `sub_140001020` and the orphaned `.pdata` entry `unk_140004880` (`sub rsp, 358h`)? Because `sub_140001030` was compiled with MSVC `/Od`, **every source-level variable and intermediate result lives in plaintext on the native thread stack `[rsp+0x00..0x360]`**. No matter how heavily the Outer VM encrypts `v_TMP` (`ctx+0xF8`) and `v_RAX` (`ctx+0x38`) — or how heavily the Inner VM encrypts `0x140031000` — every architectural store *must* decrypt and write true plaintext to `[rsp+disp]`.

That turned a 45-minute full emulation into a **`27.6-second` targeted replay**:

- **12-Segment Snapshot Replay + Forced Branch Flip:** From the native trace, we captured full `(GPRs, RFLAGS, ctx_10000, ctx_31000, stack)` snapshots at each of the **12 non-repeating control-flow segments** (avoiding repeated loop iterations) and replayed only those 12 segments in Unicorn with a **range-filtered memory hook (`begin = FRAME_RSP`, `end = FRAME_RSP + 0x370`)**. Because `0x5A17C3E9` only took the `< 0` arm at the final branch `0x1404C447F`, we cloned the snapshot at `0x1404C447F` and cleared `SF` in `ctx+0x10` (`v_RFLAGS`), forcing the real VM bytecode to execute the previously unvisited `BB_FIN_EL` (`0x1404C46F0..0x1404C494E`).
- **Two Replay Issues:** Even with range filtering, two VM behaviors initially corrupted def-use extraction:
  1. *Dummy pre-store reads:* Every 25-byte `VM_CISC_OP_*` stack store (`op = 0x1E, 0x65..0x69`) performs **two dummy 32-bit reads** of `[rsp+disp]` right before writing `[rsp+disp]`. Stripping up to two trailing self-reads isolated the true source operands.
  2. *`if`-arm stop target:* Setting Unicorn's stop condition on an `if` branch to `vip == start_of_else` missed the jump over the `else` block; switching to `vip >= merge_vip` bounded every diamond.
- **Direct Equation Solving + Single-Block Basis Probing:** Across all 12 segments, the stack hook captured all `288` atomic read/write and branch operations covering 100% of reachable bytecode. Multi-round loop values solved `261 / 288` operations directly (with `7` unconditional/housekeeping transitions fixed structurally); for the remaining `13` single-visit statements and `7` branch predicates (`261 + 7 + 13 + 7 = 288`), replaying each isolated ~15-op block over basis inputs (`0`, `1 << b`, `0x11111111`, `0x12345678`) recovered every constant, mask, and rotation without an SMT solver.

---

## 5. Outer Macro-VM Encoding and the Recovered Control-Flow Graph

With the Outer trace decoded, the Outer VM's instruction set is compact (all `28` active handlers are listed in the Outer Opcode Map at the end of this post):

- **25-Byte Polymorphic CISC Engine (`op = 0x1E, 0x65..0x69` — `88.1%` of dynamic trace):** Six handlers share the same CISC ALU/memory core and differ only in the field byte permutation of their 13-byte encrypted header `bc[0..12]` (for example, `0x65` packs field widths `(1,1,4,2,1,4)` at `{0,1,2,6,8,9}`, while `0x66` packs `(1,4,1,1,4,2)` at `{0,1,5,6,7,11}`). The trailer `bc[13..24]` is uniform across all six (`has_imm32`, encrypted `imm32`, `0x0010` `v_RFLAGS`, sub-op byte, and `0x00000019` step):
```text
  op=0x65 @ 0x1404B365E: 78 D8 23 A8 C1 10 3A A5 61 2A DF 6B 2B | 01 | DE 20 94 D4 | 10 00 | 00 | 19 00 00 00
  op=0x66 @ 0x1404B36E3: 1B 56 6D 18 0C 5B 27 C9 8E D6 9B 68 79 | 00 | 8A BC 43 20 | 10 00 | 00 | 19 00 00 00
  op=0x1E @ 0x1404B3760: 4D C3 FC 30 1B 30 1F 94 D2 98 01 46 40 | 00 | 5E C9 FE DB | 10 00 | 00 | 19 00 00 00
```
  Each architectural 32-bit stack store compiles to 6–7 chained 25-byte ops (~450,000 retired x86-64 instructions): two ops compute encrypted `RSP + disp` in `ctx+0xF8`, two ops compute encrypted `val` in `ctx+0x38`, and the store op decrypts both, issues the two dummy reads, and writes plaintext to `[rsp+disp]`.
- **Rolling-Key Ratchet (`op = 0x17` + `0x18`, `909` adjacent pairs):** `0x17` (`6` B, `sub_1401F2034`) and `0x18` (`10` B, `sub_1401D97D0`) fold `ctx+0x1B0`/`ctx+0x198` into `ctx+0x280`/`ctx+0x254` without touching architectural GPRs or stack slots.
- **Signed-Magnitude Branches (`op = 0x0D, 0x3D, 0x3E` `17` B; `op = 0x0F, 0x42` `8` B):** Bit 31 of the 32-bit offset encodes direction (`1` = backward jump, e.g., `op=0x0F` at `0x1404BDD98` carries `A8 9F 00 80` -> `-0x9FA8` -> `0x1404B3DF0`).
- **Native Call Escape (`op = 0x02` at `0x1404C42B4`, `11` B):** Bytes `E0 28 4B 00 80 00 20 10 00 00 31` embed RVA `0x00001020` (`sub_140001020`). The VM exits its context, marshals `v_RCX` -> `ECX`, calls `sub_140001020` natively, captures `EAX`, and resumes at `0x1404C42BF`.

Putting all 12 replayed segments together yields the full control-flow graph of `sub_140001030` (`8` 32-bit state words `s0..s7`, a 7-round outer loop with a nested 4-round inner loop, a 10-round countdown loop, the native escape to `sub_140001020`, and all 7 conditional diamonds — block-by-block formulas in the Basic-Block Table at the end of this post):

```mermaid
flowchart TB
    subgraph S0["Prolog and init"]
        P("`**BB_PROLOG + BB_INIT**
0x1404B352C..0x1404B3DD7
init s0..s7 from arg_0, i = 0`")
    end

    subgraph S1["Loop 1 · outer rounds"]
        L1H{{"`**BB_L1_HDR**
0x1404B3DF0
i < 7 ?`"}}
        L1B("`**BB_L1_BODY**
0x1404B3E6B..0x1404B712A
ARX mix, test s6, 4000h`")
        L1I("`**BB_L1_IF**
0x1404B713B`")
        L1E("`**BB_L1_ELSE**
0x1404B80DE`")

        subgraph S2["Loop 2 · inner rounds"]
            L2H{{"`**BB_L2_HDR**
0x1404B9130
j < 4 ?`"}}
            L2M("`**BB_L2_MIX**
0x1404B91AB..0x1404BAE0C
(m2 & 3Fh) == 2Ah ?`")
            L2B("`**BB_L2_BYTE**
0x1404BB563..0x1404BBC24
(uint8_t)s0 < (uint8_t)s4 ?`")
            L2N("`**BB_L2_NEXT**
0x1404BC06A
j++ → jmp 0x1404B9130`")
        end

        L1T("`**BB_L1_TAIL**
0x1404BC0CC..0x1404BD566
(w2 & 7) == 5 ?`")
        L1N("`**BB_L1_NEXT**
0x1404BDD3E
i++ → jmp 0x1404B3DF0`")
    end

    subgraph S3["Loop 3 · countdown"]
        L3H{{"`**BB_L3_HDR**
0x1404BDDF1
k = 9..0`"}}
        L3B("`**BB_L3_BODY**
(s0 & 80000000h)
(z0 & 1Fh) == 11h, k--`")
    end

    subgraph S4["Native call and return"]
        FIN("`**BB_FINAL**
0x1404C2605..0x1404C447F
op=0x02 call sub_140001020(h)
test eax, eax`")
        FI("`**BB_FIN_IF**
0x1404C4490`")
        FE("`**BB_FIN_EL**
0x1404C46F0`")
        RET("`**BB_RET**
0x1404C494E..0x1404C4D44
EAX = a + b + s0 + s2 + s4 + s6`")
    end

    P --> L1H
    L1H -->|"i < 7"| L1B
    L1B -->|"!= 0"| L1I
    L1B -->|"== 0"| L1E
    L1I --> L2H
    L1E --> L2H
    L2H -->|"j < 4"| L2M
    L2M --> L2B
    L2B --> L2N
    L2N --> L2H
    L2H -->|"j == 4"| L1T
    L1T --> L1N
    L1N --> L1H
    L1H -->|"i == 7"| L3H
    L3H -->|"k >= 0"| L3B
    L3B --> L3H
    L3H -->|"k < 0"| FIN
    FIN -->|"< 0"| FI
    FIN -->|">= 0"| FE
    FI --> RET
    FE --> RET

    class P blue
    class L1H,L2H,L3H amber
    class L1B,L2M,L2B,L1T,L3B purple
    class L1I,L1E,FI,FE teal
    class L2N,L1N slate
    class FIN,RET green
    style S0 fill:#111519,stroke:#2a323a,stroke-width:1px,color:#7e8a93
    style S1 fill:#111519,stroke:#2a323a,stroke-width:1px,color:#7e8a93
    style S2 fill:#111519,stroke:#2a323a,stroke-width:1px,color:#7e8a93
    style S3 fill:#111519,stroke:#2a323a,stroke-width:1px,color:#7e8a93
    style S4 fill:#111519,stroke:#2a323a,stroke-width:1px,color:#7e8a93
    classDef blue fill:#1b2127,stroke:#4a5560,stroke-width:1px,color:#e8ebe6
    classDef purple fill:#1b2127,stroke:#4a5560,stroke-width:1px,color:#e8ebe6
    classDef teal fill:#1b2127,stroke:#4a5560,stroke-width:1px,color:#e8ebe6
    classDef slate fill:#1b2127,stroke:#2a323a,stroke-width:1px,color:#7e8a93
    classDef amber fill:#1b2127,stroke:#e3ef55,stroke-width:1.2px,color:#e3ef55
    classDef green fill:#1b2127,stroke:#9fd9b5,stroke-width:1.2px,color:#9fd9b5
    classDef red fill:#1b2127,stroke:#ff9a92,stroke-width:1.2px,color:#ff9a92
    linkStyle default stroke:#9aa5ae,stroke-width:1.2px
```

---

## 6. Recovering the Virtualized Entry Point (`start`) and Rebuilding a Clean PE32+ Binary

Before stripping the five Code Virtualizer sections, we also had to restore `start` (`0x140002CF0`). Code Virtualizer left the original `.pdata` (`0x140007000`) and `.rdata` `UNWIND_INFO` descriptors intact on disk:

- `0x140007078`: `BeginAddress = 0x2CF0`, `EndAddress = 0x2D02` (`18` bytes), `UnwindData = 0x4934` (`unk_140004934`: `01 04 01 00 04 42` -> `SizeOfProlog = 4`, `UWOP_ALLOC_SMALL` `0x28`, i.e., `sub rsp, 28h`).

Tracing `loc_1404ADE60` until execution leaves `.rtcod` back to `.text` hits exactly two targets: `sub_1400030C0` (`_security_init_cookie`) at `RSP_entry - 0x30`, followed by a tail jump to `sub_140002B74` (`__scrt_common_main_seh`) at `RSP_entry`. That uniquely fixes all 18 bytes of `start`: `48 83 EC 28 E8 C7 03 00 00 48 83 C4 28 E9 72 FE FF FF`.

With both virtualized routines recovered, we rebuilt `CodeVirtualizerEagleBlack_devirt.exe` so that every OS loader invariant — ASLR, x64 SEH unwinding, checksum, and IDA FLIRT analysis — works without carrying any Oreans runtime code:

```mermaid
flowchart LR
    O("`**Protected PE**
2,038 KiB
10 sections`")
    T1("`**1 · Patch sub_140001030**
0x416 B native x64
E8 28 FC FF FF → sub_140001020`")
    T2("`**2 · Restore start**
0x140002CF0
18-byte mainCRTStartup`")
    T3("`**3 · Write UNWIND_INFO**
@ 0x140005440
repoint EXCEPTION dir → .pdata (0x7000)`")
    T4("`**4 · Extract relocs**
PageRVA 0x4000 → .reloc (0xA000)
strip 5 VM sections`")
    N("`**CodeVirtualizerEagleBlack_devirt.exe**
19.0 KiB, 6 sections
ASLR + SEH valid`")

    O --> T1
    T1 --> T2
    T2 --> T3
    T3 --> T4
    T4 --> N

    class O slate
    class T1,T2,T3,T4 blue
    class N green
    classDef blue fill:#1b2127,stroke:#4a5560,stroke-width:1px,color:#e8ebe6
    classDef purple fill:#1b2127,stroke:#4a5560,stroke-width:1px,color:#e8ebe6
    classDef teal fill:#1b2127,stroke:#4a5560,stroke-width:1px,color:#e8ebe6
    classDef slate fill:#1b2127,stroke:#2a323a,stroke-width:1px,color:#7e8a93
    classDef amber fill:#1b2127,stroke:#e3ef55,stroke-width:1.2px,color:#e3ef55
    classDef green fill:#1b2127,stroke:#9fd9b5,stroke-width:1.2px,color:#9fd9b5
    classDef red fill:#1b2127,stroke:#ff9a92,stroke-width:1.2px,color:#ff9a92
    linkStyle default stroke:#9aa5ae,stroke-width:1.2px
```

Four design constraints shaped the rebuild:

1. **Zero-`.rdata` Freestanding Code in `0x140001030..0x14000277F`:** Compiling the recovered CFG to freestanding x86-64 code with zero external CRT/constant-pool references produced `0x416` bytes (`1,046` bytes — easily fitting inside the original `0x1744`-byte `RUNTIME_FUNCTION` slot / `0x1750`-byte span before `main`). We resolved the sole `IMAGE_REL_AMD64_REL32` fixup at `0x1400013F4` directly to `sub_140001020` (`rel32 = 0x1020 - 0x13F8 = -0x3D8`, encoding `E8 28 FC FF FF`) and `0xCC`-padded the leftover `0x133A` bytes through `0x14000277F` (`0x132E` B inside the `RUNTIME_FUNCTION` span + `12` B alignment padding).
2. **Repairing x64 SEH Instead of Reusing Stale `UNWIND_INFO`:** Simply repointing `IMAGE_DIRECTORY_ENTRY_EXCEPTION` from `.ehx` (`0x514010`) back to `.pdata` (`0x7000`) would leave `RUNTIME_FUNCTION[0]` pointing at `unk_140004880` (`sub rsp, 358h`), which no longer matches our new `0x416`-byte prologue (`push rbp..r15; sub rsp, 20h`). We placed the new 24-byte `UNWIND_INFO` (`01 14 0A 00 14 34 0E 00 14 32 10 F0 0E E0 0C D0 0A C0 08 70 07 60 06 50`) into `.rdata` tail space at `0x140005440` (bumping `.rdata` `VirtualSize` `0x143C -> 0x1458`) and updated `RUNTIME_FUNCTION[0]` at `0x140007000` to `{0x1030, 0x1446, 0x5440}`.
3. **Rescuing ASLR Relocations From `.rtreloc`:** Stripping `.rtreloc` without extracting the relocations breaks `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE` because `.rtreloc` replaced the original `.reloc` section. Inspection showed block 0 of `.rtreloc` (`0x140515000`, `0x30` bytes) still holds the unmodified `20` `DIR64` entries for `PageRVA = 0x4000` (`.rdata` pointers `0x140004210..0x140004428`), while blocks 1–68 relocate only `.rtdat` (`off_14000E000`, `off_14000E490`, and the 64 `VM_CTX` pages). Slicing out just that 48-byte block into a new `.reloc` section at `0x14000A000` restored full ASLR support.
4. **Stripping All Five VM Sections:** Removing `.rtdat`, `.rtcod`, `.ehx`, `.rtreloc`, and `.cvc1`, updating `NumberOfSections = 6`, `SizeOfImage = 0xB000`, and recomputing `OptionalHeader.CheckSum` cut the executable by **107×** on disk and **157×** in virtual memory:

| Metric | `CodeVirtualizerEagleBlack.exe` | `CodeVirtualizerEagleBlack_devirt.exe` |
|---|---:|---:|
| Disk Size | `2,086,912` B (`2,038.0 KiB`) | **`19,456` B (`19.0 KiB`)** |
| `SizeOfImage` | `0x6BE000` (`6,904 KiB`) | **`0x00B000` (`44 KiB`)** |
| Sections | `10` (`.text` .. `.cvc1`) | **`6` (`.text`, `.rdata`, `.data`, `.pdata`, `.rsrc`, `.reloc`)** |
| `.text` Entropy | `6.57` | **`4.27`** |
| Runtime (`0x5A17C3E9`) | `~2,905 ms` (wall-clock incl. OS spawn; `~2,830 ms` VM compute) | **`~36 ms` (OS spawn) / `< 0.001 ms` (`sub_140001030`)** |

---

## 7. IDA Pro Before/After Verification and 15/15 Branch Equivalence Proof

In the original binary, IDA Pro sees only `call sub_140516000; jmp loc_1404ADxxx` stubs at `start` (`0x140002CF0`) and `sub_140001030` (`0x140001030`). Opening `CodeVirtualizerEagleBlack_devirt.exe` in IDA Pro matches FLIRT signatures on `start`, `_security_init_cookie`, `__scrt_common_main_seh`, and `main`, and resolves x86-64 control flow for `sub_140001030`:

```asm
; Rebuilt start @ 0x140002CF0 (size = 0x12)
start proc near
  0x140002CF0: 48 83 EC 28              sub     rsp, 28h
  0x140002CF4: E8 C7 03 00 00           call    _security_init_cookie   ; sub_1400030C0
  0x140002CF9: 48 83 C4 28              add     rsp, 28h
  0x140002CFD: E9 72 FE FF FF           jmp     __scrt_common_main_seh  ; sub_140002B74
start endp

; Rebuilt sub_140001030 @ 0x140001030 (size = 0x416 — prologue, native call & epilogue)
sub_140001030 proc near
  0x140001030: 48 89 5C 24 18           mov     [rsp+18h], rbx
  0x140001035: 55                       push    rbp
  0x140001036: 56                       push    rsi
  0x140001037: 57                       push    rdi
  0x140001038: 41 54                    push    r12
  0x14000103A: 41 55                    push    r13
  0x14000103C: 41 56                    push    r14
  0x14000103E: 41 57                    push    r15
  0x140001040: 48 83 EC 20              sub     rsp, 20h
  0x140001044: 44 8D 91 CD 9A 71 3B     lea     r10d, [rcx+3B719ACDh]   ; s3
  0x14000104B: 8B F9                    mov     edi, ecx
  0x14000104D: 81 F7 B9 47 26 8E        xor     edi, 8E2647B9h          ; s2
  0x140001053: 44 8D 99 27 B3 D8 51     lea     r11d, [rcx+51D8B327h]   ; s1
  ...
  0x1400013E5: 45 8D 3C 2C              lea     r15d, [r12+rbp]
  0x1400013E9: 41 81 F7 5D C3 E7 91     xor     r15d, 91E7C35Dh         ; h
  0x1400013F0: 41 8B CF                 mov     ecx, r15d
  0x1400013F3: E8 28 FC FF FF           call    sub_140001020           ; native h ^ 0x80F2
  0x1400013F8: 85 C0                    test    eax, eax
  0x1400013FA: 79 15                    jns     short loc_140001411
  0x1400013FC: 41 81 F7 85 4A 71 D3     xor     r15d, 0D3714A85h
  0x140001403: 41 03 EF                 add     ebp, r15d
  0x140001406: 8D 85 17 9E C8 52        lea     eax, [rbp+52C89E17h]
  0x14000140C: 44 33 E0                 xor     r12d, eax
  0x14000140F: EB 13                    jmp     short loc_140001424
loc_140001411:
  0x140001411: 41 8D 87 3B D9 A1 47     lea     eax, [r15+47A1D93Bh]
  0x140001418: 33 E8                    xor     ebp, eax
  0x14000141A: 8B C5                    mov     eax, ebp
  0x14000141C: 35 71 E2 35 B6           xor     eax, 0B635E271h
  0x140001421: 44 03 E0                 add     r12d, eax
loc_140001424:
  0x140001424: 41 8D 04 2C              lea     eax, [r12+rbp]
  0x140001428: 03 C6                    add     eax, esi
  0x14000142A: 41 03 C6                 add     eax, r14d
  0x14000142D: 03 C7                    add     eax, edi
  0x14000142F: 03 C3                    add     eax, ebx
  0x140001431: 48 8B 5C 24 70           mov     rbx, [rsp+70h]
  0x140001436: 48 83 C4 20              add     rsp, 20h
  0x14000143A: 41 5F                    pop     r15
  0x14000143C: 41 5E                    pop     r14
  0x14000143E: 41 5D                    pop     r13
  0x140001440: 41 5C                    pop     r12
  0x140001442: 5F                       pop     rdi
  0x140001443: 5E                       pop     rsi
  0x140001444: 5D                       pop     rbp
  0x140001445: C3                       retn
sub_140001030 endp
```

To confirm bit-exact semantic equivalence beyond the single hardcoded input `0x5A17C3E9`, we loaded `CodeVirtualizerEagleBlack_devirt.exe` through the Windows loader with ASLR active (`LoadLibraryExW` -> `0x7FF77B460000`), verified `RtlLookupFunctionEntry` on both `sub_140001030` (`0x7FF77B467000`) and `start` (`0x7FF77B467078`), and compared outputs against the original `EAGLE64` (Black) VM across 10 inputs hitting **all 15/15 branch outcomes** (both arms of all 7 conditional diamonds plus the `b0 == b1` equality boundary at `0x1404BBC24`):

| Input `x` | `CodeVirtualizerEagleBlack.exe` (`loc_1404ADED0`) | `CodeVirtualizerEagleBlack_devirt.exe` (`sub_140001030`) | Rare / Boundary Paths Hit | Status |
|---:|---:|---:|---|:---:|
| `0x5A17C3E9` | `0x3A051072` | `0x3A051072` | `0x1404BBC24` (`b0 == b1`), `0x1404C2053` (`(z0 & 0x1F) == 17`) | **MATCH** |
| `0x00000000` | `0x8A48B701` | `0x8A48B701` | `0x1404BAE0C` (`(m2 & 0x3F) == 42`) | **MATCH** |
| `0x00000001` | `0xEA5A4798` | `0xEA5A4798` | `0x1404BD566` (`(w2 & 7) == 5`), `0x1404C2053` | **MATCH** |
| `0xFFFFFFFF` | `0x1CDA0689` | `0x1CDA0689` | `0x1404BD566` (`(w2 & 7) == 5`) | **MATCH** |
| `0x80000000` | `0x2AF0B1ED` | `0x2AF0B1ED` | `0x1404C447F` (`(int32_t)t >= 0`), `b0 == b1`, `0x1404BD566` | **MATCH** |
| `0x7FFFFFFF` | `0x300BDC04` | `0x300BDC04` | `0x1404BAE0C`, `0x1404C2053` | **MATCH** |
| `0x12345678` | `0xD1284C34` | `0xD1284C34` | `0x1404BBC24` (`b0 == b1`) | **MATCH** |
| `0xDEADBEEF` | `0xBD926D43` | `0xBD926D43` | `0x1404C447F` (`t >= 0`), `0x1404BAE0C`, `0x1404BD566` | **MATCH** |
| `0xCAFEBABE` | `0xEDDEA50A` | `0xEDDEA50A` | Common ARX path | **MATCH** |
| `0x01020304` | `0xE68610C5` | `0xE68610C5` | `0x1404C447F` (`t >= 0`), `0x1404C2053` | **MATCH** |

---

## Outer Opcode Map (`off_14000E000`)

| Op | Outer Handler | Inner Bytecode VA | Calls | Len | Semantics |
|---:|---|---|---:|---:|---|
| `0x00` | `sub_1401C4298` | `0x1401CAD40` | 2 | 8 | `VM_ALLOC_FREE_FRAME` — `RSP` / `v_RSP ∓= 0x358` (`sub/add rsp, 358h`) |
| `0x02` | `sub_1401CA410` | `0x1401F2154` | 1 | 11 | `VM_CALL_NATIVE` — Marshals `v_RCX` -> `ECX`, calls `ImageBase + bc[6..9]` (`sub_140001020`) |
| `0x0A` | `sub_1401F142C` | `0x1401D13E0` | 2 | 8 | `VM_SYNC_INIT` — Resets `VM_CTX` scratch keys (`+0x148, +0x150, +0x198, +0x1B0..+0x250`) |
| `0x0B` | `sub_1401F11A4` | `0x1401CCF64` | 643 | 6 | `VM_BRANCH_TARGET` — Basic-block entry label / rolling-key resync |
| `0x0D` | `sub_1401DF840` | `0x14020B058` | 76 | 17 | `VM_JCC_A` — Conditional relative branch on `v_RFLAGS` (`ctx+0x10`) |
| `0x0F` | `sub_140201348` | `0x1401E8DA4` | 42 | 8 | `VM_JMP_A` — Unconditional signed-magnitude relative jump |
| `0x17` | `sub_1401F2034` | `0x140207A50` | 909 | 6 | `VM_KEY_RATCHET_A` — Folds `ctx+0x1B0` / `ctx+0x198` into `ctx+0x280` |
| `0x18` | `sub_1401D97D0` | `0x1401DC4C0` | 909 | 10 | `VM_KEY_RATCHET_B` — Updates `ctx+0x254`, `ctx+0x18D`, `ctx+0x280` |
| `0x1D` | `sub_14021D8B8` | `0x14021D9E0` | 1 | 8 | `VM_ENTRY_BOOTSTRAP` — Initial opcode dispatched at `0x1404B352C` |
| `0x1E` | `sub_14020A4C8` | `0x14022C49C` | 3,352 | 25 | `VM_CISC_OP_F` — 25-byte CISC ALU / memory micro-op (permutation F) |
| `0x23` | `sub_1401D34BC` | `0x140266504` | 16 | 15 | `VM_PUSH_GPR_EXIT` — Pushes decrypted `v_GPR` onto native stack (`RSP -= 8`) |
| `0x2D` | `sub_1401E51DC` | `0x1402087C8` | 2 | 9 | `VM_ADD_RSP_18` — Discards 24 bytes of entry scratch stack (`RSP += 0x18`) |
| `0x3D` | `sub_1402AAD4C` | `0x1402D9628` | 151 | 17 | `VM_JCC_B` — Polymorphic variant of `VM_JCC_A` |
| `0x3E` | `sub_1402B17B8` | `0x1402C0610` | 129 | 17 | `VM_JCC_C` — Polymorphic variant of `VM_JCC_A` |
| `0x42` | `sub_140200DD4` | `0x1402C778C` | 29 | 8 | `VM_JMP_B` — Polymorphic variant of `VM_JMP_A` |
| `0x65` | `sub_1402CF810` | `0x140360280` | 3,646 | 25 | `VM_CISC_OP_A` — 25-byte CISC ALU / memory micro-op (permutation A) |
| `0x66` | `sub_1401F8294` | `0x1403940B0` | 4,028 | 25 | `VM_CISC_OP_B` — 25-byte CISC ALU / memory micro-op (permutation B) |
| `0x67` | `sub_1401EA708` | `0x1403BA368` | 4,254 | 25 | `VM_CISC_OP_C` — 25-byte CISC ALU / memory micro-op (permutation C) |
| `0x68` | `sub_140262744` | `0x1403ED2A8` | 3,586 | 25 | `VM_CISC_OP_D` — 25-byte CISC ALU / memory micro-op (permutation D) |
| `0x69` | `sub_140316A84` | `0x14042EC1C` | 3,834 | 25 | `VM_CISC_OP_E` — 25-byte CISC ALU / memory micro-op (permutation E) |
| `0x6A` | `sub_14034EC80` | `0x1403D7A0C` | 7 | 15 | `VM_LOOP1_IDX` — Loop 1 index update (`0x1404B3F4C`) |
| `0x6B` | `sub_1403EB4C8` | `0x140411C2C` | 10 | 15 | `VM_DEC_SETFLAGS` — Decrements countdown counter & updates `v_RFLAGS` (`0x1404C2593`) |
| `0x6C` | `sub_1402A1410` | `0x140381310` | 28 | 15 | `VM_INC_SETFLAGS_A` — Increments inner loop counter & updates `v_RFLAGS` (`0x1404BC06A`) |
| `0x6D` | `sub_140212A84` | `0x14046CC24` | 45 | 15 | `VM_INC_SETFLAGS_B` — Loop counter increment (`0x1404B929C`, `0x1404BDD3E`) |
| `0x6E` | `sub_1401F20BC` | `0x140429668` | 2 | 10 | `VM_POPFQ` — Pops native stack qword into `v_RFLAGS` (`RSP += 8`) |
| `0x73` | `sub_1401F4CE0` | `0x14040D064` | 2 | 10 | `VM_PUSHFQ` — Pushes `v_RFLAGS` onto native stack (`RSP -= 8`) |
| `0x76` | `sub_14022136C` | `0x140450DCC` | 49 | 15 | `VM_POP_PUSH_GPR` — Transfers GPR between native stack and `VM_CTX` (`RSP ±= 8`) |
| `0x7C` | `sub_1403EBEEC` | `0x140305050` | 1 | 16 | `VM_EXIT` — Releases `ctx+0x170` lock, restores 16 GPRs + `RFLAGS`, executes `ret` |

---

## Outer and Inner `VM_CTX` Layout

| Outer `VM_CTX` (`0x140010000`) | Field | Inner `VM_CTX` (`0x140031000`) | Field |
|---:|---|---:|---|
| `+0x00` / `+0x08` | `v_R8` / `v_RDX` | `+0x00..+0x15F` | Inner virtual register bank (8-byte slots, lazily encrypted via Ways 0/1) |
| `+0x10` / `+0x18` | `v_RFLAGS` / `v_R11` | `+0x160` | Bus-encrypted ALU result accumulator |
| `+0x20` / `+0x28` | `v_RCX` (`arg_0`) / `v_R12` | `+0x180` / `+0x228` / `+0x253` | **Lazy Cache Way 0:** `slot_off (u16)`, `key32 (u32)`, `mode (u8)` |
| `+0x30` / `+0x38` | `v_R9` / `v_RAX` | `+0x188` | Pre-relocated `.rtcod` base (`0x1400FA000`) |
| `+0x40` / `+0x48` | `v_RSP` / `v_RDI` | `+0x1A0` | ALU operand width selector (`0=8b, 1=16b, 2=32b, 3=64b`) |
| `+0x58` / `+0x60` | `v_R13` / `v_RBX` | `+0x1A4` / `+0x20C` / `+0x1A9` | **Lazy Cache Way 1:** `slot_off (u16)`, `key32 (u32)`, `mode (u8)` |
| `+0x68` / `+0x70` | `v_R14` / `v_R10` | `+0x1B8` / `+0x238` | Operand B / Operand A bus-encrypted operand slots |
| `+0x78` / `+0x80` / `+0x88` | `v_RBP` / `v_R15` / `v_RSI` | `+0x1D0` / `+0x240` | Auxiliary opaque state / dead-path source |
| `+0xF8` | `v_TMP` (encrypted addr/value bus) | `+0x1F8` / `+0x1FC` | Cache hit way selector (`0`, `1`, `0xFF`) / operand-ready flag |
| `+0x14C` / `+0x198` / `+0x1B0` | Rolling keys `K_op`, `K_imm`, `K_bc` | `+0x218` | Pre-relocated Inner handler table (`off_14000E490`) |
| `+0x160` / `+0x170` | `v_VIP` / `in_use` spinlock | `+0x254` | Rolling Inner bytecode offset key (`u32`) |
| `+0x178` / `+0x200` | `.rtcod` base / `off_14000E000` | `+0x25C` | Atomic `in_use` spinlock (`u32`) |
| `+0x254` / `+0x280` | Ratcheted key state (`u32` / `u64`) | `+0x260` | `inner_VIP` pointer |

---

## Outer `VIP` Basic-Block Table (`0x1404B352C..0x1404C4D44`)

Stack frame variable map (`sub rsp, 358h`): `[rsp+0x360]` = `arg_0` (`x`), `[rsp+0x20/0x34/0x28/0x24/0x2C/0x30/0x38/0x40]` = `s0..s7`, `[rsp+0x170/0x16C/0x178]` = `i, j, k`, `[rsp+0x48..0x49]` = `b1, b0`, `[rsp+0x168]` = `h`, `[rsp+0x33C]` = `t = sub_140001020(h)`, `[rsp+0x44/0x58]` = `a, b`, `[rsp+0x340]` = return `EAX`.

| Block | Outer `VIP` Range | Term Op | Taken / Fallthrough | Recovered Operations |
|---|---|---:|---|---|
| `BB_PROLOG` | `0x1404B352C..0x1404B36A9` | `0x00` | `0x1404B36B1` | Pop 16 GPRs + `RFLAGS`, `mov [rsp+8], ecx`, `sub rsp, 358h` |
| `BB_INIT` | `0x1404B36B1..0x1404B3DD7` | `0x68` | `0x1404B3DF0` | `s0=x^0xC73A91E5`, `s1=x+0x51D8B327`, `s2=x^0x8E2647B9`, `s3=x+0x3B719ACD`, `s4=s0^s2`, `s5=s1+s3`, `s6=s4+s5`, `s7=s0^s3`, `i=0` |
| `BB_L1_HDR` | `0x1404B3DF0..0x1404B3E5A` | `0x3E` | `0x1404BDDA0` / `0x1404B3E6B` | `cmp [rsp+170h], 7; jge BB_L3_INIT` |
| `BB_L1_BODY` | `0x1404B3E6B..0x1404B712A` | `0x3E` | `0x1404B80DE` / `0x1404B713B` | Round keys `0x19A72C35`, `0x63D8E147`, `0xB4172F69`; rotations `i+{3,11,19,7,13}`; `test s6, 4000h; jz BB_L1_ELSE` |
| `BB_L1_IF` | `0x1404B713B..0x1404B80D6` | `0x0F` | `0x1404B90DF` | `v0=ror(s0+0x73B9E251,5)`, `v1=rol(s3^0xC4186F93,17)`, `s0^=v1`, `s1+=v0`, `s4^=(s0+s1)` |
| `BB_L1_ELSE` | `0x1404B80DE..0x1404B90C6` | `0x1E` | `0x1404B90DF` | `v0=rol(s1^0x2E71C5A9,9)`, `v1=ror(s2-0x6E2CB799,21)`, `s2+=v0`, `s3^=v1`, `s5+=(s2^s3)` |
| `BB_L2_HDR` | `0x1404B9130..0x1404B919A` | `0x3D` | `0x1404BC0CC` / `0x1404B91AB` | `cmp [rsp+16Ch], 4; jge BB_L1_TAIL` |
| `BB_L2_MIX` | `0x1404B91AB..0x1404BAE0C` | `0x3D` | `0x1404BB1A9` / `0x1404BAE1D` | Constants `0x045D9F3B`, `0x27D4EB2D`, `0x7C38DEA3`; `(m2 & 0x3F) == 42` |
| `BB_L2_IF1` | `0x1404BAE1D..0x1404BB1A1` | `0x42` | `0x1404BB563` | `s0^=(m2+0xE9317B45)`, `s2+=(m1^0x4D82A6F1)`, `s3-=(m0+0x718C35E9)` |
| `BB_L2_EL1` | `0x1404BB1A9..0x1404BB54A` | `0x68` | `0x1404BB563` | `s0+=(m0^0x36A9D217)`, `s2^=(m2+0xB7254E83)`, `s3+=(m1^0x59C31AF7)` |
| `BB_L2_BYTE` | `0x1404BB563..0x1404BBC24` | `0x3D` | `0x1404BBE28` / `0x1404BBC35` | `b0=(uint8_t)s0`, `b1=(uint8_t)s4`, `s1+=b0`, `s7^=b1`; `cmp b0, b1; jae BB_L2_EL2` |
| `BB_L2_IF2` | `0x1404BBC35..0x1404BBE20` | `0x0F` | `0x1404BC019` | `s5^=0xA31E75C9`, `s6+=(b1^0x2785D4B3)` |
| `BB_L2_EL2` | `0x1404BBE28..0x1404BC000` | `0x65` | `0x1404BC019` | `s5+=0x5B9C21E7`, `s6^=(b0+0xD64138AF)` |
| `BB_L1_TAIL` | `0x1404BC0CC..0x1404BD566` | `0x0D` | `0x1404BD913` / `0x1404BD577` | `w0=rol(s0+s2+s4,i+5)`, `w1=ror(s1^s3^s5,i+15)`, `w2=(s6+s7)^(w0+w1)`; `(w2 & 7) == 5` |
| `BB_L1T_IF` | `0x1404BD577..0x1404BD90B` | `0x42` | `0x1404BDD02` | `s1^=(w2+0xC58A31E9)`, `s4+=(w0^0x417D26B3)`, `s6-=(w1+0x8F12C745)` |
| `BB_L1T_EL` | `0x1404BD913..0x1404BDCC4` | `0x69` | `0x1404BDD02` *(37 B ratchet/label gap after `0x1404BDCDD`)* | `s1+=(w1^0x29E47A65)`, `s4^=(w2+0xD7135CB9)`, `s6+=(w0^0x63A8E217)` |
| `BB_L3_HDR` | `0x1404BDDF1..0x1404BDE5B` | `0x3D` | `0x1404C2605` / `0x1404BDE6C` | `cmp [rsp+178h], 0; jl BB_FINAL` (`k = 9..0`) |
| `BB_L3_BODY` | `0x1404BDE6C..0x1404C01F9` | `0x3E` | `0x1404C0E20` / `0x1404C020A` | Rotations `k+{3,7,11,17}`, `ck=(k+1)*0x6D2B79F5`, `s0+=q0`, `s1^=q1`; `test s0, s0; jns BB_L3_EL1` |
| `BB_L3_IF1` | `0x1404C020A..0x1404C0E18` | `0x0F` | `0x1404C19C4` | `s2^=ror(q0-0x1BE8C4DB,9)`, `s3+=rol(q1^0x529C81D7,13)` |
| `BB_L3_EL1` | `0x1404C0E20..0x1404C19AB` | `0x65` | `0x1404C19C4` | `s2+=rol(q0^0x731E459B,5)`, `s3^=ror(q1-0x57D2980F,19)` |
| `BB_L3_Z` | `0x1404C19C4..0x1404C2053` | `0x0D` | `0x1404C22C4` / `0x1404C2064` | `z0=(s0+s3)^(s4+s6)`, `z1=(s1^s2)+(s5^s7)`; `(z0 & 0x1F) == 17` |
| `BB_L3_IF2` | `0x1404C2064..0x1404C22BC` | `0x0F` | `0x1404C2542` | `s4+=(z0^0x3C91A7E5)`, `s5^=(z1+0xB82D54C3)` |
| `BB_L3_EL2` | `0x1404C22C4..0x1404C2529` | `0x65` | `0x1404C2542` | `s4^=(z1+0xE5317A29)`, `s5+=(z0^0x64C8D193)` |
| `BB_FINAL` | `0x1404C2605..0x1404C447F` | `0x3E` | `0x1404C46F0` / `0x1404C4490` | `f0..f3`, `a=f0^f2`, `b=f1+f3`, `h=(a+b)^0x91E7C35D`, `t=sub_140001020(h)`; `test t, t; jns BB_FIN_EL` |
| `BB_FIN_IF` | `0x1404C4490..0x1404C46E8` | `0x42` | `0x1404C494E` | `a+=(h^0xD3714A85)`, `b^=(a+0x52C89E17)` |
| `BB_FIN_EL` | `0x1404C46F0..0x1404C4935` | `0x68` | `0x1404C494E` | `a^=(h+0x47A1D93B)`, `b+=(a^0xB635E271)` |
| `BB_RET` | `0x1404C494E..0x1404C4D44` | `0x7C` | Native `ret` | `EAX = a + b + s0 + s2 + s4 + s6`, `add rsp, 358h`, restore GPRs, `ret` |
 
