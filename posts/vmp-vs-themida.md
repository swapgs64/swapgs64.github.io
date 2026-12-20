# VMProtect vs. Themida / Code Virtualizer: VM Architecture Comparison

This post compares VMProtect 3.x with two Oreans engines, Themida 3.x x64 and Code Virtualizer 4 x64. Every number, address and instruction below is taken from four earlier posts on this blog, one per sample:

- [VMProtect 3.10 Analysis](#p=vmp-devirt): `login.vmp.exe`, VMProtect x64 v3.x Ultra, analyzed with passive snapshot + Unicorn + Triton.
- [VMProtect 3.12 Devirtualization](#p=vmp312): `crackme.vmp.exe`, analyzed mostly statically.
- [Themida 3.2.4 Devirtualization](#p=themida-devirt): `app_x64_protected.exe`, Themida x64 v3.2.4.52, `TIGER64 (White)` and `TIGER64 (Red)` VMs.
- [Code Virtualizer 4 Devirtualization](#p=code-virtualizer-devirt): `CodeVirtualizerEagleBlack.exe`, Code Virtualizer 4 x64, the dual-layer `EAGLE64 (Black)` Outer/Inner VM, recovered with a passive dump, a native-speed pointer-table trace and a 12-segment Unicorn replay.

No new measurements were made for this post. Where the earlier posts leave a question open, this post says so.

VMProtect translates ordinary instructions into a stack-based ISA. Themida uses coarser handlers that address context slots directly. Code Virtualizer implements each Outer handler as a program for a second, Inner VM.

---

## At a Glance

| Property | VMProtect 3.12 (`crackme`) | VMProtect 3.10 (`login`) | Themida 3.2.4 (`TIGER64`) | Code Virtualizer 4 (`EAGLE64 Black`) |
| :--- | :--- | :--- | :--- | :--- |
| Machine model | Stack machine with a virtual register file | Stack machine with a virtual register file | Register/stack hybrid, slot-addressed operands | Two nested VMs: an Outer CISC macro-VM (25-byte ALU/memory records) over a 774-handler Inner micro-VM |
| VM context location | Native stack: `RBP = VSP`, `RSP = VREGS` (512 B) | Native stack: `0x2D0` B workspace below `entry_RSP` | Static `VM_CONTEXT` struct in `.themida`, pinned to `RBP` | Two 32 × 4 KB page pools in `.rtdat`: Outer at `0x140010000`, Inner at `0x140031000`, claimed per thread |
| Context randomization | Fixed 18-slot frame order (in this build) | Spill order permuted per VM instance | Field offsets randomized per VM (none of the compared fields match) | Fixed layouts in this build; inner register offsets are keyed per fetch and up to two slots are value-encrypted |
| Dispatch | 256-entry `int32` relative table at `R11` | Tableless: `R8 += decrypted delta`, plus `RET` dispatch | 1,158-entry offset table to `E9` trampolines, next VA cached in context | Outer: 146-slot writable pointer table (144 handlers) to Inner stubs; Inner: direct-threaded, next `u16` handler index + `int32` VIP delta inline |
| Bytecode | Plain, forward, `VIP` encrypted only at entry | Rolling-key encrypted, forward and backward instances | Linked-list packets, rolling-key encrypted operands | Packed 4.10 MiB `.rtcod`; 25-byte Outer ALU/memory records with permuted encrypted headers; the Inner stream adds a rolling offset key and lazy slot encryption |
| Conditional branches | Inside the VM (branchless `VIP` select + `VM_JMP`) | Inside the VM (branchless select, can switch instance) | Exit the VM in the traced macro (`VM_COND_EXIT` → native `ret`) | Inside the Outer VM (`VM_JCC_A/B/C` on `v_RFLAGS`, signed-magnitude `VM_JMP_A/B`) |
| Native calls | In-VM `VM_CALL_NATIVE` + out-of-VM resume stubs | 6-byte call-bridge trampolines in `.vmp0` | `VM_EXIT_CALL` + full context spill/reload | `VM_CALL_NATIVE` (`op 0x02`): `v_RCX` → `ECX`, native call, capture `EAX`, resume |
| Integrity in VM path | Salted CRC32, `RDTSC`-indexed, 3,251 entries | `.vmp0` CRC-32 + `CPUID(1)` + `OSBuildNumber` folded into pointers | Separate `ANTI-*` macros; no in-handler CRC described in the post | Entry gate on every call: header tag `0x4B33FA12`, encrypted call-site record, live `E8/E9` byte check; `int 3` on mismatch |

Each row compares VMProtect with Themida and VMProtect with Code Virtualizer; the two Oreans products are not compared with each other. The sections below cover each row.

---

## 1. VM Instances per Binary

Themida generates several differently configured VMs per build. The protection log for the sample lists three:

- Machine #1: `TIGER64 (Red) VM`, `2,342 KB`
- Machine #2: `TIGER64 (White) VM`, `1,139 KB`
- Machine #3: `Internal (Lightning) VM`, `281 KB`

Each protected macro is bound to one of them. In this build, all five `ANTI-*` blocks, the `STR-DEC` boundary and the OEP share one `TIGER64 (Red)` instance (`RBP = 0x140033C48`). The single user VM macro runs on `TIGER64 (White)` (`RBP = 0x1402DFFA2`). `Internal (Lightning)` belongs to SecureEngine's loader and was not lifted.

VMProtect 3.12 also contains two VM engines. `.oPe` (the application VM) is still compressed when the process starts, which is probably why the packer section `.80R` carries its own copy of the same engine. Backward liveness slicing over both 256-entry tables showed a relocated mirror:

| Feature | `.80R` Packer VM | `.oPe` App VM |
|---|---|---|
| `VM_ENTER` | `0x14023DFC9` | `0x140068E39` |
| `DISPATCH` | `0x14023E0C2` | `0x140068F32` |
| Handler table | `0x14023C5C8` (256 slots) | `0x14006B480` (256 slots) |
| `VIP` cipher | `~imm32 - 0x36198322 -> bswap -> dec` | identical |
| CRC32 salts | `0xD5B2EBA6`, `0x0D2A34AB`, `0x4C1FCF0F`, `0xFA393A37` | identical |

Themida's VMs are configured differently from one another. VMProtect 3.12's two VMs are relocated copies of one engine, used at different load stages.

VMProtect 3.10 shows a third pattern: several register-rotating instances coexist inside one virtualized function and hand control to each other. Register-invariant profiling over `10,607` dispatches of `0x140001880` found:

| Instance | `VIP` | `VSP` | `VIP` step |
| :--- | :--- | :--- | :--- |
| A | `R9` | `R10` | forward `+4..+28 B` |
| B | `RBP` | `RDI` | forward `+6..+30 B` |
| C (in `0x140001920` and import thunks) | `RSI` | `RDI` | backward `-6, -7, -14, -30, -60 B` |

The two VMProtect samples differ here: 3.12 uses fixed `RSI = VIP` and `RBP = VSP`, while 3.10 rotates registers between instances. The posts do not establish whether the cause is the version, the protection profile (the 3.10 build was Ultra) or per-function settings.

Code Virtualizer 4 differs again: it uses two nested layers instead of several engines. `.rtdat` holds two handler tables and two separate 32-page thread-context pools:

| `EAGLE64 (Black)` layer | Table | Handlers | Context pool |
| :--- | :--- | ---: | :--- |
| Outer macro-VM | `off_14000E000..0x14000E490` | `144` populated (`146` slots, 2 null) | `32 × 4 KB` at `0x140010000..0x14002F000`, base pointer `qword_140030000` |
| Inner micro-VM | `off_14000E490..0x14000FD28` | `774` unique (`787` slots, 13 null) | `32 × 4 KB` at `0x140031000..0x140050000`, base pointer `qword_140051000` |

All `144` Outer handlers are implemented as Inner VM programs. An Outer handler such as `op=0x65` (`sub_1402CF810`) performs no arithmetic itself: it pushes Inner init opcode `0x33` and its own Inner bytecode offset (`0x266280` → `0x140360280`), then jumps to the Inner gate at `loc_1404AFF06`. One 25-byte Outer instruction can therefore retire up to `5,094` Inner dispatches, or roughly `80,000` x86-64 instructions.

The code these layers interpret lives in `.rtcod` (`0x1400FA000`, `VSize 0x41A000`, `RawSize 0`), a `4,300,800`-byte executable region that is LZMA-unpacked from four `.cvc1` streams on first call. Only two sites in `.text` are virtualized: `start` (`0x140002CF0`) and `sub_140001030` (`0x140001030`). Both begin with the same 10-byte stub: `call sub_140516000; jmp` into `.rtcod`.

The `sub_140001030` trace contains `25,756` Outer dispatches but only `2,859` unique Outer `VIP`s and `28` active Outer opcodes. The Outer handler count is small, so the cost comes from how far each Outer instruction expands.

In summary: VMProtect 3.12 has two copies of one engine, VMProtect 3.10 rotates several instances inside one function, Themida binds macros to several differently configured engines, and Code Virtualizer nests two layers.

---

## 2. Where the Virtual State Lives

VMProtect and the two Oreans engines store virtual state in different places.

### Themida: a static, randomized struct

Both `TIGER64` engines keep their entire state in one struct at a fixed address inside `.themida`, held in `RBP`. Native registers, `VIP`, `VSP`, rolling keys, the handler table pointer and virtual `RFLAGS` are all fields of that struct. Themida randomizes the field offsets per generated VM; the two recovered layouts share no offset for the fields compared below:

| Field | `TIGER64 (White)` | `TIGER64 (Red)` |
| :--- | :--- | :--- |
| `VIP` | `+0x08F` | `+0x11F` |
| `VSP` | `+0x06F` | `+0x0E2` |
| `rolling_bytecode_key` | `+0x0DF` | `+0x0B2` |
| `rolling_handler_key` | `+0x01D` | `+0x0F7` |
| `handler_table_base` | `+0x004` | `+0x15C` |
| `vRAX` | `+0x166` | `+0x071` |
| `sizeof` | `0x178` (376 B) | `0x17C` (380 B) |

Several fields sit at odd offsets (`+0x01D`, `+0x08F`, `+0x0DF` in White), so the struct is not naturally aligned and gives structure-recovery tools little to latch onto.

Because the context is global, the White VM prologue reads `gs:[0x30]` (`TEB.NtTib.Self`), hashes it to pick a context entry, and keeps a lock refcount at `[RBP + 0xE7]`, released with `lock sub dword ptr [rbp + 0xE7], 1` on exit:

```nasm
0x1404621B6: 65 48 a1 30 00 00 00 00 00 00 00   movabs rax, qword ptr gs:[0x30] ; TEB.NtTib.Self
0x1404621C1: 48 39 f5                           cmp    rbp, rsi                 ; 0x1402DFFA2
0x1404621C4: 0f 85 92 01 00 00                  jne    0x14046235C
0x1404621CA: 48 c1 e0 20                        shl    rax, 0x20
```

### VMProtect: the native stack

VMProtect keeps no global context. `VM_ENTER` spills the native registers onto the caller's stack, carves out a virtual register file below them, and uses native `RSP` as its base.

In 3.12 the layout is fixed:

- `RSI` = `VIP`
- `RBP` = `VSP`, with the 18-slot native frame at `[VSP + 0x00 .. 0x88]` in the order `r12, rbp, r11, r10, rax, rdi, r8, 0, RFLAGS, r14, rsi, r13, r9, r15, rcx, rdx, rbx, RET_ADDR`
- `RSP` = `VREGS`, a 512 B register file at `(VSP - 0x200) & ~0xF`, addressed by both 8-bit and 16-bit indices
- `R11` = handler table base

3.10 reserves a fixed `0x2D0`-byte (720 B) workspace below `entry_RSP`. The virtual register file sits at `[RSP + 0x00 .. +0x1C0]` and the virtual stack grows down toward it. Sentinel injection across two functions showed that the native register save order differs between VM instances: `RBP` lands at `[entry_RSP - 0x38]` in one function and at `[entry_RSP - 0x10]` in the other.

Because the context lives in the caller's own stack frame, VMProtect needs no per-thread context claim (Themida selects a context by `gs:[0x30]`/TEB and refcounts at `[RBP+0xE7]`; EAGLE64 claims a page with `lock cmpxchg` at `ctx+0x170`). This follows from the layout; the posts report no concurrent-call test. The virtual stack can grow into the register file, so 3.10 checks for a collision at handler tails and before exit:

```nasm
0x140060401: lea  rbx, [rsp + 0x1c8]     ; vCTX upper bound (RSP + 0x1C8)
0x140060413: cmp  rsi, rbx               ; verify VSP (RSI) did not collide with vCTX
0x140060420: ja   0x1400604F4            ; safe -> jump to VM_EXIT via `jmp r11`
```

### Code Virtualizer: two context pools in `.rtdat`

Neither EAGLE64 layer keeps its state on the native stack or in a single global struct. Each thread claims a 4 KB page from a 32-page pool:

| Layer | Context pool | Base pointer | Claim / release |
| :--- | :--- | :--- | :--- |
| Outer | `0x140010000..0x14002F000` | `qword_140030000` | `lock cmpxchg [rbp+0x170]`; `op 0x7C` clears it |
| Inner | `0x140031000..0x140050000` | `qword_140051000` | `lock cmpxchg [rbp+0x25C]`; Inner exit `lock sub [rbp+0x25C], 1` |

Both entry gates compute `ImageBase` position-independently and walk `rbp` in `+0x1000` strides. Neither layer calls `TlsGetValue` or `HeapAlloc`; `.rtreloc` pre-relocates three qwords inside every one of the `64` cold context pages (Outer `+0x160`, `+0x178`, `+0x200`; Inner `+0x188`, `+0x218`, `+0x260`) plus the two pool base pointers.

The post lists fixed layout offsets for this build. Selected Outer fields are `v_RFLAGS` at `+0x10`, `v_RCX` (the incoming argument) at `+0x20`, `v_RAX` at `+0x38`, `v_RSP` at `+0x40`, `v_TMP` at `+0xF8`, the rolling keys at `+0x14C`/`+0x198`/`+0x1B0`, `v_VIP` at `+0x160` and the `in_use` lock at `+0x170`. The Inner context has a `+0x00..+0x15F` virtual register bank, operand buses at `+0x1B8`/`+0x238`, a rolling offset key at `+0x254`, its `in_use` lock at `+0x25C` and `inner_VIP` at `+0x260`. The post does not describe per-build randomization of these offsets.

EAGLE64 instead keys access to the register file. Inner virtual-register offsets are XORed with a rolling 32-bit key on every fetch, and up to two recently written 8-byte slots are kept encrypted in RAM. The context layout stays fixed; what is protected is the register offsets and, for up to two slots, the stored values.

Themida and VMProtect 3.10 randomize at different levels. Themida reshuffles the layout of a struct in static memory. VMProtect 3.10 reshuffles the stack spill order and which native registers play `VIP` and `VSP`. The same sentinel test worked against both: load 15 distinct 64-bit sentinels (`RAX = 0x1111111111110001` .. `R15 = 0xFFFFFFFFFFFF000F`) before `VM_ENTER` and record where each one lands. EAGLE64 does not move its context fields in this build and keys the view of the register file instead (above). The CV post did not use sentinel injection; it recovered state from a native-speed Outer trace and from the plaintext MSVC `/Od` stack frame.

---

## 3. Instruction Set Shape

### VMProtect: a stack ISA

VMProtect's handlers move values between the register file and the virtual stack and do arithmetic on the stack top. The 3.12 post classifies the handler variants in the 256-slot table into 13 classes, 259 in total. There are no `AND`/`OR`/`XOR`/`NOT` opcodes; `NOR` and `NAND` serve as a complete basis for bitwise operations.

| Handler Class | Slots |
|---|---:|
| `VM_PUSH_REG` / `VM_POP_REG` | 46 |
| `VM_READ_MEM` / `VM_WRITE_MEM` | 67 |
| `VM_ADD` / `VM_SUB` | 25 |
| `VM_NOR` / `VM_NAND` | 16 |
| `VM_SHL` / `VM_SHR` / `VM_SHLD` / `VM_SHRD` | 34 |
| `VM_MUL` / `VM_IMUL` / `VM_DIV` / `VM_IDIV` | 23 |
| `VM_GET_VSP` / `VM_SET_VSP` | 17 |
| `VM_PUSH_IMM` | 8 |
| `VM_POP_FLAGS` | 5 |
| `VM_CRC32` | 4 |
| `VM_RDTSC` / `VM_CPUID` | 7 |
| `VM_CALL_NATIVE` | 3 |
| `VM_JMP` / `VM_EXIT` | 4 |
| **Total** | **259** |

After backward liveness slicing, the `VM_NAND_64` handler (`Op 0x4A`) keeps 9 of its 18 instructions:

```asm
; AFTER backward liveness slicing, Op 0x4A (9 live insns -> canonical ~A | ~B = NAND64)
  0x140069A63: mov r9,[rbp]
  0x140069A71: mov rax,[rbp+8]
  0x140069A7A: not r9
  0x140069A7E: not rax
  0x140069A82: or r9,rax
  0x140069A8C: pushfq
  0x140069A90: pop rax
  0x14006BC51: mov [rbp+8],r9
  0x140068F51: mov [rbp],rax
```

Every operation pushes its `RFLAGS` result (`pushfq; pop rax; mov [rbp], rax`), so flags are ordinary stack values. A `NOR`-based basis makes bitwise operations expensive: the 3.10 post expresses `XOR(a, b) = NOR(NOR(a, b), NOR(NOR(a, a), NOR(b, b)))`, which is 5 `vNOR` operations for one native `xor`. 3.12 synthesizes `CQO` without a dedicated handler: `ADD64(NOT(SHR64(x, 0x3F)), 1)`, which equals `-(x >> 63)`.

### Themida: slot-addressed, higher-level handlers

`TIGER64` handlers take encrypted 16-bit context offsets as operands and read or write context fields directly. The packet for `H[51]` (`VM_MOVSXD ulen -> vRAX`):

```text
Offset:  +0x00  +0x01  +0x02  +0x03  +0x04  +0x05  +0x06  +0x07  +0x08  +0x09
Bytes:  [ 7c     20  ][ 3c     32  ][ 9f     d6  ][ 91     00     00     00  ]
         \__________/  \__________/  \__________/  \________________________/
          enc_dst_u16   next_op_enc   enc_src_u16     next_vip_delta (int32)
           (0x207C)                    (0xD69F)         +145 (+0x91)
```

The decoded destination is `0x0166`, the offset of `vRAX` in the White context. The handler writes the result straight there, with no push/pop through `VSP`:

```nasm
0x1403FBB3A: add    r12, rbp                   ; r12 = 0x1402DFFA2 + 0x166 = 0x1402E0108
0x1403FBB3D: movsxd rax, r11d                  ; rax = 0x0000000000000005
0x1403FBB40: mov    qword ptr [r12], rax       ; ctx.vRAX = 5
```

The handlers lifted from the White trace are also coarser than VMProtect's. They include `VM_MOVSXD`, `VM_LEA_FRAME` (`vRDX/vRCX = frame + {0x80, 0x88, 0x30, 0xA8}`), `VM_STORE_MEM8`, `VM_STORE_MEM32` and `VM_MOV_IMM`. A virtual stack does exist (`VM_PUSH_VREG`/`VM_POP_VREG`, `VM_SUB_VSP`), but it mainly serves context spills around exits (see §7).

> [!NOTE]
> The Themida handler list comes from two traces (33 unique handlers in White, 21 in Red) and covers only what executed, not the full `TIGER64` ISA. The 1,158-entry handler table (§4) is far larger than the 33 handlers observed.

### Code Virtualizer: a CISC macro-ISA over a micro-ISA

EAGLE64's Outer VM has `144` handlers in the table but only `28` active opcodes in the traced function. The dynamic instruction mix is dominated by six 25-byte CISC ALU/memory handlers:

| Outer class | Opcodes | Dynamic dispatches | Share |
| :--- | :--- | ---: | ---: |
| CISC ALU / memory | `0x1E`, `0x65..0x69` | `22,700` | `88.1%` |
| Key ratchet | `0x17`, `0x18` | `1,818` | `7.1%` |
| Conditional / unconditional branches | `0x0D`, `0x0F`, `0x3D`, `0x3E`, `0x42` | `427` | `1.7%` |
| Basic-block target / key resync | `0x0B` | `643` | `2.5%` |
| Stack, GPR and flag moves | `0x00`, `0x23`, `0x2D`, `0x6E`, `0x73`, `0x76` | `73` | `0.3%` |
| Loop-counter updates | `0x6A..0x6D` | `90` | `0.3%` |
| Sync, bootstrap, call and exit | `0x0A`, `0x1D`, `0x02`, `0x7C` | `5` | `<0.1%` |
| **Total** | **28 active** | **25,756** | **100%** |

The six CISC handlers share the same ALU/memory core and differ only in how their 13-byte encrypted header permutes the field bytes and widths. The trailer is uniform: `has_imm32`, encrypted `imm32`, a `v_RFLAGS` offset (`0x0010`), a sub-op byte and the step `0x00000019`. A single architectural 32-bit stack store becomes 6–7 chained 25-byte ops (~450,000 retired x86-64 instructions). The chain includes two ops computing the encrypted `RSP + disp` in `ctx+0xF8`, two computing the encrypted value in `ctx+0x38`, and the store op, which decrypts both, issues two dummy reads and writes plaintext to `[rsp+disp]`.

Underneath, the Inner VM is a micro-ISA: a fixed 3-handler init (`0x33 -> 0x18 -> 0x13`) followed by repeating 4-step micro-instructions (`DECODE_A`, `DECODE_B`, `MICRO_ALU`, `COMMIT`). `MICRO_ALU` selects 8/16/32/64-bit width from `[rbp+0x1A0]`, runs the native x86-64 instruction, captures `RFLAGS` with `pushfq; pop r14`, and re-masks the result into `[rbp+0x160]`. The DECODE handlers mutate the rolling offset key at `[rbp+0x254]`, resolve 16-bit virtual-register offsets through the 2-way lazy cache, and write bus-encrypted operands to `[rbp+0x1B8]`/`[rbp+0x238]`.

VMProtect's handlers are small stack operations. Themida's handlers are coarse and address context slots directly. EAGLE64's Outer handlers have a CISC shape, but each one is a program for the Inner VM, whose micro-ops do the actual work. Every Outer handler therefore incurs the Inner-VM cost, and the CISC handlers account for `88.1%` of Outer dispatches.

---

## 4. Dispatch

### VMProtect 3.12: one central table, plain opcodes

```asm
; crackme.unpacked.exe, DISPATCH @ 0x140068F32 (no rolling key)
  0x140068F32: 0fb616               movzx      edx, byte ptr [rsi]
  0x140068F35: 41c1d1a1             rcl        r9d, 0xa1
  0x140068F39: 41f7d9               neg        r9d
  0x140068F3C: 4881c601000000       add        rsi, 1
  0x140068F43: 41d2f1               sal        r9b, cl
  0x140068F46: f8                   clc        
  0x140068F47: 4d630c93             movsxd     r9, dword ptr [r11 + rdx*4]
  0x140068F4B: 4d03cb               add        r9, r11
  0x140068F4E: 41ffe1               jmp        r9
```

Five of these nine instructions do the work: read the opcode byte, advance `VIP`, load a signed 32-bit offset from `R11 + opcode*4`, add the base and jump. The other four (`rcl`, `neg`, `sal`, `clc`) are decoys: the first three work on `R9`, which `movsxd` overwrites, and `clc` clears `CF`, which the next `add` overwrites. The table is 256 × 4 = 1,024 bytes. Opcodes are neither encrypted nor keyed.

### VMProtect 3.10: no table at all

3.10 has no global handler table. Each handler decrypts a signed delta for the next handler and adds it to a running base in `R8` (`VBASE`). It also pre-fetches and pre-decrypts the next handler's operand byte:

```nasm
; --- 1. Decrypt signed 32-bit relative handler delta in EAX ---
0x140337F3D: not    eax                                    ; bitwise NOT
0x140337F3F: inc    eax                                    ; two's-complement NEG
0x140337F45: xor    eax, 0xa015f8a4                        ; per-handler static mask
0x140337F4A: xor    eax, ebx                               ; mix with opaque base key EBX
0x140337F5D: sbb    eax, edx                               ; borrow-coupled rolling decrypt
0x140337F5F: xor    rdi, rax                               ; rolling key RDI feedback update
0x140337F64: movsxd rax, eax                               ; sign-extend 32-bit handler delta
0x140337F6D: adc    r8, rax                                ; VBASE (R8) += delta (tableless chaining)

; --- 2. Pipelined pre-fetch of NEXT handler's operand byte into R11B ---
0x140337F70: movzx  r11d, byte ptr [r9 + rbx*4 - 0x25ffb]  ; fetch encrypted operand from [VIP]
0x140337F89: lea    r9, [r9 + rbx*8 - 0x18e0f722]          ; advance VIP (R9 += 6)
0x140337F97: xor    r11b, dil                              ; pre-fetch rolling-key XOR with DIL
```

The final transfer is obfuscated (`call $+5; pop rcx; add rcx, 0xa; jmp rcx`). Some handlers dispatch with `mov [rsp], r8; ret` instead of `jmp`. That accounts for `870` of the `10,607` dispatches in `0x140001880` (8.2%).

### Themida: table plus trampolines plus a cached next pointer

`TIGER64 (White)` reads a table of `1,158` 64-bit offsets at `0x140435C29`. The values come in pairs exactly 5 bytes apart, consistent with a 5-byte `E9 rel32` jump stub in front of each handler. Each handler then resolves the next handler's address early and stores it in the context (`[RBP + 0x67]`):

```nasm
0x1402F853E: 49 c1 e2 03           shl  r10, 3                 ; handler_index * 8
0x1402F8543: 4c 01 d1              add  rcx, r10               ; &handler_table[idx]
0x1402F854D: 4c 8b 01              mov  r8, qword ptr [rcx]    ; load trampoline VA
0x1402F8550: 48 89 e8              mov  rax, rbp
0x1402F8560: 48 05 67 00 00 00     add  rax, 0x67
0x1402F8566: 4c 89 00              mov  qword ptr [rax], r8    ; ctx.next_handler_va = r8
```

At the end of the handler, that cached address goes through a cancelling add/sub mask before the jump:

```nasm
0x1403FBB67: mov    rcx, qword ptr [rbp + 0x67]; rcx = 0x140047725
0x1403FBB6A: add    rcx, 0x3a128601            ; opaque mask
0x1403FBB7B: add    qword ptr [rbp + 0x8f], rbx; VIP = 0x1406ED427 + 0x91 = 0x1406ED4B8
0x1403FBB7E: push   rcx ; pop r9
0x1403FBB81: sub    r9, 0x3a128601             ; r9 = 0x140047725
0x1403FBB88: jmp    r9                         ; dispatch next handler
```

### Code Virtualizer: a writable Outer table over direct-threaded Inner handlers

The Outer VM dispatches through `off_14000E000`, a table of `146` qword function pointers in writable `.rtdat` (`0x14000E000..0x14000E490`). `144` entries are populated (indices `0x26` and `0x27` are null), and each points at an Inner-VM entry stub, not at native handler code. The Inner VM has no central dispatcher: each of the `774` handlers reads the next 16-bit handler index (`[inner_VIP+2]`) and a signed 32-bit `inner_VIP` delta (`[inner_VIP+4]` or `[inner_VIP+5]`), advances `[rbp+0x260]`, mixes dead `and`/`or`/`xor` on unused registers, and jumps with `jmp reg`. The Inner handler table base is pre-relocated at `ctx+0x218`.

The writable Outer table is also what the CV post used to trace the VM. It mapped the passive dump, replaced the `144` pointers with 160-byte ring-buffer logging stubs and called `loc_1404ADED0` directly. This produced the full `25,756`-dispatch Outer trace at native CPU speed without modifying any code byte.

```mermaid
flowchart LR
    subgraph VMP312["VMProtect 3.12"]
        A1["movzx edx, byte [rsi]"] --> A2["r9 = r11 + int32 [r11 + rdx*4]"]
        A2 --> A3["jmp r9"]
    end
    subgraph VMP310["VMProtect 3.10"]
        B1["decrypt delta with rolling key RDI"] --> B2["r8 += delta"]
        B2 --> B3["prefetch next operand into r11b"]
        B3 --> B4["jmp / ret to r8"]
    end
    subgraph TIG["Themida TIGER64"]
        C1["idx from decrypted packet"] --> C2["ctx+0x67 = table[idx] (E9 stub)"]
        C2 --> C3["VIP += int32 link"]
        C3 --> C4["masked jmp to ctx+0x67"]
    end
    subgraph CV["Code Virtualizer EAGLE64"]
        D1["Outer: 146-slot writable pointer table"] --> D2["Inner stub: push 0x33 + inner bytecode offset"]
        D2 --> D3["Inner: fetch u16 handler index + i32 VIP delta"]
        D3 --> D4["jmp reg (direct-threaded)"]
    end
```

Each design leaves a different static footprint. VMProtect 3.12 has one dispatcher and one table, so finding `R11` gives the whole handler set. VMProtect 3.10 has no such anchor; the handler graph appears only by following decrypted deltas. Themida has a table, but it points at trampolines and the jump target sits in a randomized context field. EAGLE64 has two tables, the writable Outer pointer table and the Inner table, but the Outer table points at stubs and each Inner handler's next target is an inline 16-bit index plus a 32-bit delta.

---

## 5. Bytecode Layout and Encryption

### VMProtect 3.12: encrypted entry, plain stream

In 3.12, the bytecode stream is plaintext and only the entry point is encrypted. Each virtualized function pushes an `imm32` and calls `VM_ENTER`, which converts it to `VIP`:

```c
uint64_t decrypt_vip(uint32_t imm32) {
    uint32_t esi = ~imm32;                 // 0x140068E9E: not esi
    esi -= 0x36198322u;                    // 0x140068EA6: sub esi, 0x36198322
    esi  = __builtin_bswap32(esi);         // 0x140068EBA: bswap esi
    esi -= 1u;                             // 0x140068EC2: dec esi
    return 0x100000000ULL + (uint64_t)esi; // 0x140068EED..0x140068EF7
}
```

After entry, opcodes and operands are read in plaintext with no rolling key. Protection comes from placement and constant encoding instead:

- Bytecode is packed into slack space: `decrypt_vip(0x6C737A9D)` for `sub_1400016F0` lands at `0x14002735C` inside `.pdata`, and other chunks sit in the wiped IAT area of `.rdata`.
- 64-bit constants are encoded as `imm64 + *(uint64_t*)0x140067xxx`, i.e. read from live handler machine code. Patching one byte of a handler corrupts every constant derived from it.

### VMProtect 3.10: six layers

The 3.10 post lists six stacked layers. The three that live inside the VM loop:

| Layer | Target | Primitive |
| :--- | :--- | :--- |
| Handler-delta stream cipher | 32-bit next-handler delta | `delta = (((~raw + 1) ^ 0xA015F8A4 ^ EBX) - EDX - CF) mod 2^32`; `RDI ^= sext32(delta)` |
| Byte-wide rolling operand cipher | 8-bit `vCTX` indices, small immediates | `b = raw ^ DIL`, then `inc -> rol1 -> adc 0x3b -> xor 0xe8 -> xor AL -> neg -> rol1 -> neg -> sub DL -> neg`; feedback `DIL ^= b` |
| 32-bit `BSWAP` + MBA immediate cipher | 32-bit immediates and displacements | `x = ((raw ^ EDI) + RSI - 0x6A877566) -> BSWAP32 -> (x + 2*RSI + 0x189029AF) -> NEG32 -> (x ^ 0x0F6A0A50 ^ EBX)` |

The rolling key in `RDI`/`DIL` is updated by every handler, so decrypting any operand depends on the full execution history. The bytecode is also scattered: `VIP (R9)` ranges over `0x14000E48F..0x140870C4F` (8,792,000 B), almost the entire `.vmp0` section.

### Themida: linked-list packets with a feedback key

`TIGER64` bytecode isn't contiguous either. Each packet ends with an explicit signed `int32` link to the next one. In `Macro #8`, `VIP` jumps around a `3,918`-byte pool (`0x1406EC777..0x1406ED6C5`). Operand words are decrypted against a rolling key `K_df` at `[RBP + 0xDF]`, and the key changes with every decrypted value. The `H[51]` walkthrough from the Themida post:

```nasm
0x1403FB9E9: mov  dx, word ptr [vip + 4]       ; edx = 0x0000D69F
0x1403FB9F7: add  edx, dword ptr [rbp + 0xdf]  ; 0x0000D69F + 0xEEBFD42B = 0xEEC0AACA
0x1403FBA04: add  edx, dword ptr [rbp + 0x3f]  ; 0xEEC0AACA + 0x224460C8 = 0x11050B92 (mod 2^32)
0x1403FBA11: sub  dword ptr [rbp + 0xdf], edx  ; K_df' = 0xEEBFD42B - 0x11050B92 = 0xDDBAC899
0x1403FBA2F: xor  word ptr [rbp + 0xfe], dx    ; slot_fe' = 0xD5F3 ^ 0x0B92 = 0xDE61
```

followed by a per-handler static unmask (`xor r11w, 0xde48`) that turns `0xDE61` into the context offset `0x0029`.

Themida and VMProtect 3.10 are closer to each other than either is to 3.12: both chain operand decryption through a key that every handler mutates. They differ in where the key lives. Themida keeps it in a context field (`[RBP + 0xDF]`); VMProtect 3.10 keeps it in a native register (`RDI` in the example above), and the register depends on the instance.

### Code Virtualizer: packed image, two keyed streams

EAGLE64's bytecode is not one stream. `.rtcod` is a `4,300,800`-byte executable region that does not exist on disk (`RawSize = 0`); it is LZMA-unpacked from four streams in `.cvc1` (`1,698,488` bytes → `4,300,800` bytes, `39.49%` / `2.53x`) on first entry:

| Chunk | `.rtcod` destination | Unpacked | `.cvc1` packed | Ratio | Main contents |
| ---: | ---: | ---: | ---: | ---: | :--- |
| `0` | `0x1400FA000` | `1,073,152` B | `357,156` B | `3.00x` | `774` Inner handlers + start of Outer stubs |
| `1` | `0x140200000` | `1,077,248` B | `398,597` B | `2.70x` | Outer handler stubs & Inner bytecode |
| `2` | `0x140307000` | `1,073,152` B | `414,741` B | `2.59x` | Outer handler stubs & Inner bytecode |
| `3` | `0x14040D000` | `1,077,248` B | `527,994` B | `2.04x` | Inner bytecode, pool gates, Outer bytecode |

The CISC ALU/memory instructions in the Outer stream are fixed 25-byte records; the branch, call and exit opcodes described below are 8 to 17 B. The 13-byte header is encrypted and its field layout permutes across the six CISC variants; the trailer carries the encrypted `imm32`, a `v_RFLAGS` offset, a sub-op byte and a fixed `0x19` step. Two rolling keys at `ctx+0x1B0` and `ctx+0x198` are ratcheted into `ctx+0x280`/`ctx+0x254` by adjacent `0x17`/`0x18` pairs (`909` in the trace); `VM_BRANCH_TARGET` (`0x0B`, `643` calls) resyncs the keys at basic-block entries. Branch offsets use a signed-magnitude encoding (§7).

The Inner stream is a different encoding: a 16-bit handler index plus a signed 32-bit `inner_VIP` delta per handler, with 16-bit virtual-register offsets XORed against the rolling key at `[rbp+0x254]`. The DECODE handlers mutate that key (`if (key & 2) key ^= 0x60932782; key |= 0x87F53A57`), and operand values travel on encrypted buses (`+0x1B8` and `+0x238`). This is where EAGLE64 differs from VMProtect's two samples: neither splits the work across two VM layers, whereas here the Outer stream protects control flow and immediates and the Inner stream protects register identity and values.

The Inner VM also does not keep its whole register file encrypted. It keeps up to two recently written 8-byte slots encrypted in RAM (Way 0/Way 1) and leaves the rest as plaintext; the write path uses `ct = pt - k64` (Mode 0) or `rol64(pt - k64, 0xD7)` (Mode 1), with `k64 = (k32 << 32) | k32`, and the read path applies the exact inverse. On eviction or Inner exit the slot is decrypted back to RAM and the way tag becomes `0xFF`. The post counts `1,897` inlined cache-check sites across `0x140133480..0x1401BC4DA`.

The four samples encrypt their bytecode differently. VMProtect 3.12 encrypts only the entry `VIP` and leaves the stream plaintext; VMProtect 3.10 stacks six layers, including a byte-wide rolling operand cipher. Themida encrypts operands in linked packets with a rolling key in the context. EAGLE64 LZMA-packs the `.rtcod` image, encrypts Outer instruction fields, and adds a second key schedule plus lazy value encryption inside the Inner VM. In the CV sample, the Outer `VIP` range is compact (`0x1404B352C..0x1404C4D44`, `2,859` unique `VIP`s), while Inner handler bytecode lives in separate blocks across `.rtcod` (e.g. `0x140360280` for `op=0x65`).

---

## 6. Handler Obfuscation

The four samples hide handler semantics in different ways.

VMProtect mostly hides work under dead instructions and stack-depth tricks:

- 3.12: dead `shld`/`shrd`/`bts`/`rcl` on registers that get clobbered right after. Backward liveness slicing removed `1,022` of `2,703` instructions (37.8%) across the handler table. The decoys fooled a mnemonic classifier on three handlers: `Op 0x43` looked like `VM_SHRD_64` (actually `VM_ADD_32`), `Op 0x4A` looked like `VM_SHLD_32` (actually `VM_NAND_64`), and `Op 0x4D` looked like `VM_SHLD_64` (actually `VM_SHR_16`).
- 3.10: zero-displacement `call $+5` (`E8 00 00 00 00`) to break stack-depth tracking, executed `40,734` times in one 32-byte compare. The post reports this as 3.24% of executed instructions on an unpinned-`RDTSC` trace. Memory displacements are also obscured with opaque register values, e.g. `[rsp + rax*4 - 0x1A6F3AA0]` with `rax = 0x69BCEAA`, which works out to `+8`. In the hottest handler (`0x140337FA9`), `4` of `51` instructions (7.8%) touch VM state.

Themida combines junk instructions with polymorphic cloning. In White, `VM_PUSH_VREG` exists as three handlers with different scratch registers, operand offsets and key-mixing operators:

| Clone | Insns | VIP Offset | Rolling-Key Equation |
| :--- | :-: | :-: | :--- |
| `0x140040EFD` | `177` | `[VIP + 0]` | `add r15d, [rbp+0xdf]` |
| `0x1401A9290` | `180` | `[VIP + 0]` | `sub ebx, [rbp+0xdf]; add ebx, [rbp+0xe3]` |
| `0x1402BDF5E` | `171` | `[VIP + 4]` | `xor r8d, [rbp+0xe3]` |

Junk density in sampled handlers: in the last 25 instructions of the Red handler `H=0x140038029`, 17 are dead (68.0%); in the White handler `H[51]`, `6` of `100` instructions compute the result.

VMProtect 3.10's hottest handler has 4 of 51 instructions touching VM state (7.8%), close to the 6 of 100 (6.0%) computing the result in Themida's `H[51]`, although the two figures count different things. The decoys complicate classification in different ways: VMProtect 3.12 has one handler per slot with decoy instructions inside it, while Themida has several handlers per operation, so counting unique handler addresses overstates the number of distinct operations.

Code Virtualizer hides handler semantics by moving them into the Inner VM. All `144` Outer handlers are Inner VM programs, so no Outer handler has a native body that performs the advertised operation; `op=0x65` only pushes `0x33` and an Inner bytecode offset. The six CISC handlers share one core but permute the 13-byte header layout, and the branch ops come in three `VM_JCC` variants (`0x0D`, `0x3D`, `0x3E`) and two `VM_JMP` variants (`0x0F`, `0x42`). The Inner handlers add dead `and`/`or`/`xor` mixes on unused registers, MBA identity blocks in the entry gates and `1,897` inlined lazy-cache check sites. The post reports no instruction-density figures for EAGLE64 handlers, so no junk percentage can be set next to VMProtect's `37.8%` or Themida's `68.0%`.

The comparison is therefore qualitative: VMProtect puts decoys inside one handler per slot, Themida clones handlers per operation, and EAGLE64 has `774` Inner handlers behind `28` active Outer opcodes and no reported junk density.

---

## 7. Control Flow

### VMProtect: branches stay inside the VM

Both VMProtect samples compile `Jcc` into a computed `VIP` instead of a native conditional jump on the guest flags. 3.12:

> Pushes `[vip_false, vip_true]` onto `VSP`, masks the target `RFLAGS` bit via `NOR`/`NAND` into offset `0` or `8`, reads `*(uint64_t*)(VSP + offset)`, and jumps via `VM_JMP` (`Op 0x04`).

3.10 does the same, and its `vJMP` handler (`0x1400A2A4E`) can also switch from instance A to instance B while jumping:

```nasm
0x1400A2A4E: mov  ebp, 0x1e9e9601                         ; opaque constant C1 = 0x1E9E9601
0x1400A2A57: mov  rbx, qword ptr [rbp + r10 - 0x1e9e9601] ; C1 - C1 == 0 -> pop computed VIP_target from [VSP]
0x1400A2A67: lea  r10, [r10 + rbp*4 - 0x7a7a57fc]         ; 4*0x1E9E9601 - 0x7A7A57FC == +8 -> VSP += 8
0x1400A2A7A: mov  rbp, rbx                                ; load VIP_target into Instance B's VIP (RBP = 0x14076F855)
0x1400A2A7D: mov  rdi, r10                                ; hand off VSP (R10) -> Instance B's VSP (RDI)
0x1400A2A81: jae  0x140047120                             ; enter VM Instance B dispatcher
```

Loops therefore stay inside the VM as well. In the 32-iteration compare loop of `0x140001880`, every iteration executed exactly `29,874` native instructions (`bufA[31]` read at `148,558 + 31 × 29,874 = 1,074,652`), with no data-dependent native branch.

### Themida: branches leave the VM

Tracing all five paths of Themida `Macro #8` found zero intra-VM conditional `VIP` branches. Each condition is compiled into a `VM_COND_EXIT` handler that either continues the VM or exits to a native target:

```text
VM_COND_EXIT Bytecode Header @ VIP = 0x1406ED5EF

Offset:  +0x00  +0x01  +0x02  +0x03  +0x04  +0x05  +0x06  +0x07  +0x08
Bytes:  [ 95     13     00     00  ][ 80     00  ][ 74     01  ][ 50  ]
         \________________________/  \__________/  \__________/  \___/
          exit_target_rva (u32)       ret_slot      vflags_off    jcc_sel
          = 0x00001395                = 0x0080      = 0x0174      = 0x50
          (+ 0x140000000              (16*8 B)      ([RBP+0x174]) (JNE)
           = 0x140001395)
```

Before the test, the VM pushes `vRFLAGS` and the native GPRs onto `VSP` (`0x88` bytes, 17 qwords). If the condition says "stay", it drops the spill (`VSP += 0x88`) and continues. If it says "exit", it patches the return slot with `image_base + 0x1395`, releases the thread lock, pops everything and `ret`s into native code:

```nasm
0x1402FD472: cmp  r10b, 0
0x1402FD476: je   0x1402FD4F3                 ; r10b == 0 -> discard 0x88 spill & continue VM
0x1402FD490: mov  esi, dword ptr [vip + 0]    ; 0x00001395
0x1402FD49C: add  rsi, qword ptr [rbp + 0x37] ; + 0x140000000 -> 0x140001395
0x1402FD4BA: mov  r10w, word ptr [vip + 4]    ; 0x0080 (stack return-slot offset)
0x1402FD4BE: add  r10, rsp
0x1402FD4C1: mov  qword ptr [r10], rsi        ; overwrite return slot with 0x140001395
0x1402FD4CE: lock sub dword ptr [rbp + 0xe7], 1 ; vm_lock_refcount: 1 -> 0
```

In this macro every failing check jumps to the same native address (`0x140001395`, the `FLAT-1` entry), which matches the early-out structure of the source. The post does not show how `TIGER64` handles a branch whose two targets are both inside the VM; no such branch appeared in the traced macro, so this says nothing about whether the ISA has an intra-VM `Jcc`.

### Code Virtualizer: branches stay in the Outer VM

EAGLE64's conditional branches never leave the VM in the traced function. `VM_JCC_A/B/C` (`0x0D`, `0x3D`, `0x3E`, 17 B) test `v_RFLAGS` at `ctx+0x10` and redirect via a signed-magnitude relative offset; `VM_JMP_A/B` (`0x0F`, `0x42`, 8 B) apply the same encoding unconditionally. Bit 31 of the 32-bit offset selects backward, e.g. `A8 9F 00 80` at `0x1404BDD98` is `-0x9FA8` and lands at `0x1404B3DF0`. `VM_BRANCH_TARGET` (`0x0B`, `643` calls) marks basic-block entries and resyncs the rolling keys.

The full CFG of `sub_140001030` is therefore closed: `2,859` unique Outer `VIP`s across `0x1404B352C..0x1404C4D44`, `25,756` dispatches, `28` active opcodes, `3` loops and `7` data-dependent diamonds. The remaining `26` conditional branches in the trace were always-taken `+175/+191/+207`-byte zero-shift guards for inlined `n ? rot(v, n) : v`, not data-dependent control flow. The only exits from the Outer VM to native application code are `VM_CALL_NATIVE` at `0x1404C42B4` and the final `VM_EXIT` (`0x7C`).

```mermaid
flowchart TD
    subgraph V["VMProtect"]
        V1["push vip_false, vip_true"] --> V2["NOR/NAND mask on flag bit gives offset 0 or 8"]
        V2 --> V3["VM_JMP: VIP = [VSP + offset]"]
        V3 --> V4["continue in VM (maybe another instance)"]
    end
    subgraph T["Themida TIGER64"]
        T1["spill vRFLAGS + GPRs (0x88 B)"] --> T2["VM_COND_EXIT tests vRFLAGS by jcc_sel"]
        T2 -->|"stay"| T3["VSP += 0x88, next handler"]
        T2 -->|"exit"| T4["patch ret slot, pop all, ret to native"]
    end
    subgraph C["Code Virtualizer EAGLE64"]
        C1["VM_JCC_A/B/C tests v_RFLAGS at ctx+0x10"] --> C2["signed-magnitude VIP offset (bit 31 = backward)"]
        C2 --> C3["continue in Outer VM; no native branch"]
    end
```

The effect on devirtualization differs. VMProtect's virtual CFG is closed: each function becomes one bytecode graph whose edges are computed `VIP` values (657 VM basic blocks across 12 functions in 3.12, `0 / 657` unresolved). Themida's virtual CFG is cut at every condition; the control-flow skeleton is visible in native exit targets, and each straight-line VM segment between exits is lifted separately. EAGLE64's Outer CFG is also closed: every edge is a signed-magnitude `VIP` value, every basic-block entry is marked by `VM_BRANCH_TARGET`, and the Inner VM never exposes an application-level branch. Like VMProtect, EAGLE64 exposes the whole function as one recoverable CFG; the Inner VM raises the cost but leaves the CFG boundary where it is.

---

## 8. Leaving the VM: Calls, Floating Point, Exits

| Mechanism | VMProtect 3.12 | VMProtect 3.10 | Themida `TIGER64 (White)` | Code Virtualizer `EAGLE64` |
| :--- | :--- | :--- | :--- | :--- |
| Native call | `VM_CALL_NATIVE` (`0x08`, `0x84`, `0xBE`), `imm8 = nargs`, Win64 marshalling *inside* the handler | Consecutive 6-byte bridges in `.vmp0` (returns at `0x140731DD2`, `0x140731DD8`, `0x140731DDE`) | `VM_EXIT_CALL`, `1,275.5` avg native insns, then re-entry | `VM_CALL_NATIVE` (`0x02`, 11 B): marshal `v_RCX` → `ECX`, call `ImageBase + 0x1020`, capture `EAX`, resume at `0x1404C42BF` |
| Call into non-virtualized code | Exit with resume stub at `[VSP + 0x90]` (7 continuations recovered) | — | Same `VM_EXIT_CALL` path | Same `VM_CALL_NATIVE` path (the only native call in the traced function) |
| Floating point | No XMM/SSE2 handlers: each FP op exits to a 1-instruction native island (`270` islands across 12 functions) | Not covered by the test binary | Not covered by the test binary | Not covered by the post (integer-only sample) |
| Final exit | 3 identical `VM_EXIT` handlers (`0x4B`, `0xC3`, `0xFE`) pop 15 GPRs + `RFLAGS` and `ret` | `pop` + `mov [rsp+off]` restore mixed with `call $+5` shifts | `VM_EXIT_TO_NATIVE` | `VM_EXIT` (`0x7C`, 16 B): release `ctx+0x170`, restore 16 GPRs + `RFLAGS`, `ret` |

In the traced `sub_140001030`, EAGLE64 transitions to native code twice: one native call (`0x02`) and the final exit (`0x7C`). It manages the native stack frame itself: `VM_ALLOC_FREE_FRAME` (`0x00`) adjusts `RSP`/`v_RSP` by `0x358`, `VM_ADD_RSP_18` (`0x2D`) discards 24 bytes of entry scratch, and `VM_PUSH_GPR_EXIT`/`VM_POP_PUSH_GPR` (`0x23`/`0x76`) move GPRs between the context and the native stack.

VMProtect 3.12 does not virtualize SSE2. It keeps each FP instruction native and re-enters the VM after every one. The 26 islands of `sub_140001150` compute a 3×3 determinant one SSE2 instruction at a time. Each island exit goes through the salted CRC check (§9), so integrity checking runs on every FP operation.

VMProtect's overhead sits in short handlers and stack shuffling inside the VM loop. Themida's sits in its exits: every conditional branch and native call spills and reloads the register set, and `162` of `267` handler executions in White (60.7%) are context marshalling against `19` (7.1%) that do application work. EAGLE64's sits in every instruction: it makes only two native transitions in the traced function, but one 25-byte Outer op can run up to `5,094` Inner dispatches.

---

## 9. Integrity and Environment Binding

Both VMProtect samples tie correctness to the environment and the image without a branch an analyst could patch.

In VMProtect 3.12, at every function entry trampoline and every SSE2 island exit, the VM computes `idx = (RDTSC_HI + RDTSC_LO) % 0xCB3` and picks one of `3,251` 12-byte descriptors at `0x14022D78C`. It hashes that chunk with one of four salted CRC32 handlers and adds the result to the exit target:

```c
struct VmpCrcEntry {           // 3,251 (0xCB3) entries @ 0x14022D78C..0x140236FF0
    uint32_t enc_rva;          // real_rva     = enc_rva ^ 0x3B377D0B
    uint32_t enc_len;          // real_len     = enc_len ^ 0x3B377D0B
    uint32_t neg_crc;          // expected_crc = (~neg_crc + 1) = -neg_crc
};
// Exit poison delta = vmp_salted_crc32(ImageBase + real_rva, real_len) + neg_crc;
```

The entries cover `1,410,065` B (`.oPe` `1,403,300` + `.text` `2,129` + `.rdata` `2,039` + `.pdata` `2,597`). An intact image gives a delta of zero; a single modified byte makes it nonzero and sends the exit to a wrong address. Three inline checks also scan the exit target for the trap opcodes `CC`, `CD 03` and `0F 0B`, and the `VMP_CORE` heap block carries self-XOR tokens (`p ^ 0x81B2D129C45DA18E`) that break if it is relocated.

In VMProtect 3.10, import pointers are decrypted using `.vmp0` CRC-32, `CPUID(1)` output and `PEB->OSBuildNumber`:

```nasm
0x1402445F9: cpuid
0x140244607: mov  dword ptr [r11 + r8 - 0x23], eax       ; push CPUID(1).EAX
0x140244613: mov  dword ptr [r11 + r8*8 - 0x11c], ebx    ; push CPUID(1).EBX
0x140244620: mov  dword ptr [r11 + r8*2 - 0x4e], ecx     ; push CPUID(1).ECX (bit 31 = hypervisor)
0x140244625: mov  eax, edx                               ; push CPUID(1).EDX
```

Under stock Unicorn, the wrong `CPUID` bits triggered no detection branch; they produced unmapped 48-bit pointers. Emulation worked only after forwarding the host's real `CPUID` and mapping a real `TEB`/`PEB` and private heap.

In Themida, the anti-analysis features in this build are separate macros (`ANTI-1..ANTI-5`: protection state, debugger presence, registration state, code integrity, virtual PC). They run on the Red VM and write their results to stack slots. Re-running the White macro with all five slots zeroed executed the same `77,315` instructions and still set `auth_ok = 1`, so this testbed's auth logic does not depend on them. On the emulation side, the White and Red prologues ran in Unicorn with a 16 KB synthetic `TEB`/`PEB` at `0x7FF00000` and no Win32 API emulation.

> [!IMPORTANT]
> The Themida post does not describe CRC or environment values feeding into `TIGER64` handler arithmetic. SecureEngine, `Internal (Lightning)` and the `ANTI-*` macro bodies were not lifted, so this says nothing about whether Themida has such checks.

### Code Virtualizer: a loader gate

EAGLE64's integrity checks sit in `.cvc1`, before the VM runs. Every virtualized call enters through `sub_140516000`, which verifies the 64-byte master header (`hdr_seed = 0x2DD8E059`, `hdr_tag = 0x4B33FA12`) using a Murmur3/Stafford32 finalizer over `hdr_seed ^ ror32(hdr_rva, 21) ^ 0xA7D39E51`, then checks the caller against two encrypted 32-byte records at `unk_14051B0C0`. Each record is decrypted with a per-record Weyl key `k = hdr_seed ^ (idx * 0x9E3779B9)` and domain constants; `sub_14051A0FC` then reads the live bytes at the call site and requires `E8` → `sub_140516000`, `E9`, and `rel32_live == rel32_expected - 5`. An inline `E9`, `FF 25`, or `CC` fails the check and trips `int 3`.

On a cold start the same gate unpacks the four `.cvc1` LZMA chunks into `.rtcod` with zero heap allocations: `ntdll.dll` is found by walking `PEB->Ldr` and its exports are hashed with 32-bit FNV-1a to resolve `NtProtectVirtualMemory` and `NtFlushInstructionCache`; the `CLzmaDec` state lives on the stack, the probability table is the `0x3F80`-byte scratch page, and `.rtcod` itself is the output dictionary. The atomic state at `dword_14051B008` moves `0 -> 1 -> 2` (`3` = corrupt), so concurrent callers spin until unpacking finishes.

The CV post describes no per-handler CRC, `CPUID`, `RDTSC` or PEB-derived arithmetic inside the EAGLE64 VM, which does not show that none exists. Its check sits in a different place from VMProtect's exit-target checks: Themida runs separate `ANTI-*` macros, while EAGLE64 verifies at the entry gate and lets the Inner VM run once `.rtcod` is unpacked.

The CV post's bypass follows from that placement: run the binary until it has unpacked `.rtcod` and blocks in `std::cin`, dump all `1,726` pages (`0x6BE000` bytes) with `ReadProcessMemory`, map the dump and call `loc_1404ADED0` directly. No code byte is modified, and the replay never runs the loader gate.

Host-state requirements under emulation differed across the samples. VMProtect 3.10 needed the real `CPUID`, `TEB`/`PEB` and heap. Themida's White and Red prologues ran under a synthetic `TEB`/`PEB` with no API emulation. For EAGLE64, the gate binds the caller to the image and call-site bytes, but the CV post skipped it by dumping after unpack, and the Inner VM runs without the gate once `.rtcod` is dumped. VMProtect 3.12 was analyzed statically and has no emulation data point.

---

## 10. Cost

Dynamic figures come from the three traced samples: VMProtect 3.10, Themida and Code Virtualizer. VMProtect 3.12 was analyzed statically, so it has no comparable trace counts.

| Metric | VMP 3.10 `0x140001880` | VMP 3.10 `0x140001920` | Themida White (`#8`) | Themida Red (`#9`) | CV 4 EAGLE64 `sub_140001030` |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Executed native insns | `1,221,222` (pinned `RDTSC`; `1,135,478–1,331,028` unpinned) | `101,948` | `77,315` | `22,169` | `~1.8 billion` (estimated) |
| Handler dispatches | `~10,607` (unpinned `RDTSC`) | `454` | `268` (indirect dispatches) | `89` | `25,756` Outer; up to `5,094` Inner per Outer op |
| Unique handlers | `829` | `409` | `33` | `21` | `144` Outer table entries; `774` unique Inner |
| Avg insns / handler | `117.65` (median `83.0`, unpinned `RDTSC`) | `224.56` | `288.5` | `249.1` | not reported; up to `~80,000` x86-64 per 25-byte Outer op |

Note on trace counts: for VMP 3.10 `0x140001880`, the source post reports `1,221,222` instructions under pinned `RDTSC` alongside `~10,607` dispatches and `117.65` avg instructions/handler from an unpinned-`RDTSC` trace. For Themida White (`#8`), the source post reports `268` indirect dispatches (`+ 1` VM exit) in its lifting summary and `267` handler executions in its path-diff breakdown (§8).

CV's row does not fit the per-handler columns. The post estimates `~1.8 billion` x86-64 instructions for one `sub_140001030` call (`~2,830 ms` of VM compute, `~2,905 ms` wall clock including OS spawn). The `25,756` count is Outer dispatches only; one 25-byte Outer op can run `5,094` Inner dispatches, and a single 32-bit stack store is `6–7` chained 25-byte ops (`~450,000` retired x86-64 instructions). The devirtualized `sub_140001030` runs in `< 0.001 ms`.

Static size growth:

| Item | Before | After | Factor |
| :--- | ---: | ---: | ---: |
| Themida `TIGER64 (Red)` macro | `18 B` | `1,622 B` | `90.1x` |
| Themida `TIGER64 (White)` macro | `157 B` | `3,932 B` | `25.0x` |
| Themida whole file (original input → protected) | `109 KiB` | `4,116 KiB` | — |
| VMP 3.10 whole file (rebuilt native → protected) | `3,584 B` (`3.50 KiB`) | `13,772,288 B` (`13.13 MiB`) | `3,842.7x` |
| CV whole file (stripped rebuild → protected) | `19,456 B` (`19.0 KiB`) | `2,086,912 B` (`2,038.0 KiB`) | `107x` |
| CV `SizeOfImage` (stripped rebuild → protected) | `0x00B000` (`44 KiB`) | `0x6BE000` (`6,904 KiB`) | `157x` |

Both the VMP 3.10 and CV rows use the posts' stripped native rebuilds as the "before" side (the `3,584 B` CRT-less `login_devirt.exe` and the `19,456 B` six-section rebuild, respectively), not original unprotected binaries. Themida's `109 KiB` figure is the original unprotected input binary from the build log.

Each product trades static size for dynamic work differently. VMProtect handlers are short, but the `NOR`-based ISA and stack shuffling need many of them: `10,607` dispatches for one 32-byte compare, and the 3.10 sample is `3,842.7x` larger than its `3.50 KiB` rebuilt native counterpart (`13.13 MiB`). Themida's observed handlers are long (~250–290 instructions) and each trace uses few unique ones; the Red OEP, which takes `22,169` executed instructions in the VM, devirtualizes to 4 native ones. EAGLE64 keeps the Outer table at `144` handlers and the active Outer ISA at `28` opcodes but nests a second VM inside every handler: one function call expands to `~1.8 billion` x86-64 instructions, while its file ratio relative to the rebuild (`107x` on disk, `157x` virtual) is smaller than VMProtect 3.10's.

---

## 11. What Worked Against Each

| Problem | VMProtect 3.12 | VMProtect 3.10 | Themida | Code Virtualizer 4 |
| :--- | :--- | :--- | :--- | :--- |
| Finding VM state | Fixed registers (`RSI`, `RBP`, `RSP`, `R11`) | Infer `VIP`/`VSP` per handler from register deltas | Sentinel injection into a randomized struct | Two 32-page 4 KB context pools in `.rtdat`; Outer/Inner tables and layouts |
| Handler semantics | Static backward liveness slicing (`259 / 259`) | Per-handler Triton + Z3, concrete bytecode reads | Per-handler Unicorn → Triton concolic slicing | Did not lift the `774` Inner handlers; native-speed Outer pointer-table trace + 12-segment Unicorn replay of the `/Od` stack frame |
| Bytecode decryption | Not needed after `decrypt_vip` | Run concretely in Unicorn | Run concretely in Unicorn | Trace + direct equation solving over `288` captured stack operations |
| Integrity checks | Fold `RDTSC = 0` and salted CRC32 statically | Real `CPUID`/`PEB`/heap in the emulator | Synthetic `TEB`/`PEB` was enough | Passive dump after unpack (`1,726` pages); call `loc_1404ADED0` directly |
| CFG | Static walk, `657` VM BBs, `0` unresolved | Trace-based | Split at `VM_COND_EXIT` targets | Outer trace: `2,859` unique VIPs, `28` opcodes, `3` loops, `7` diamonds; `12` segments replayed; `15/15` outcomes verified |

Method choice follows the same split. With plain bytecode and a central table (VMProtect 3.12), a fully static pipeline worked. Once operand decryption depends on a rolling key mutated by every handler (VMProtect 3.10, Themida), both posts ran the VM concretely and kept symbolic reasoning inside single handlers; the 3.10 post considers static decryption of its `BSWAP` layer impractical without execution or symbolic tracking. The CV post did not lift handlers. Every Outer handler is itself an Inner VM program, so it instead worked from the writable Outer table and the plaintext `/Od` stack frame. The native pointer-table trace took `2.83 s`; the targeted replay took `27.6 s` instead of ~45 minutes.