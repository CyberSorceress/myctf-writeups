# Static Analysis & Decompiler Idioms Playbook

- **Category:** Reverse Engineering
- **Skill Level:** Intermediate
- **Primary Concepts:** Decompiler Architecture (Ghidra / Binary Ninja), Intermediate Representation (IL / AST), Compiler Optimizations, Stack Variable Recovery, Bitwise Arithmetic Idioms
- **Case Study:** Deconstructing the `XORnado` Cryptographic Loop

---

## 1. Theoretical Foundations

### 1.1 How Modern Decompilers Work
Decompilers do not translate machine code directly into original C source code. Instead, they operate through a pipeline:
1. **Disassembly:** Machine opcodes $\rightarrow$ Assembly mnemonic instructions.
2. **Control Flow Recovery:** Instructions are grouped into basic blocks and functions.
3. **Lifting to Intermediate Representation (IR):** Machine-specific instructions are converted to a generalized architecture-neutral IR (e.g., Ghidra P-Code, Binary Ninja Medium Level IL / HLIL).
4. **Data-Flow Analysis & Type Propagation:** Register allocations are mapped back to variables, stack structures, and parameters.
5. **High-Level AST Generation:** Emits structured pseudo-C code with `while`, `for`, and `if` constructs.

### 1.2 Recognizing Compiler Optimization Idioms

#### Modulo Arithmetic Optimization
Modern compilers replace expensive division/modulo CPU instructions (`idiv`) with fast bitwise operations when the divisor is a power of 2 ($2^k$):
$$x \pmod{2^k} \iff x \ \& \ (2^k - 1)$$
- $x \pmod 4 \iff x \ \& \ 3$
- $x \pmod 8 \iff x \ \& \ 7$
- $x \pmod{16} \iff x \ \& \ 15$

#### Signed Division & Remainder Adjustments
When dividing signed integers, compilers generate extra shifts to adjust for negative numbers:
```c
int32_t temp0_1 = HIGHD(var_5c);
int32_t temp1_1 = LOWD(var_5c);
uint32_t rdx_2 = temp0_1 >> 0x1e;
// (temp1_1 + rdx_2) & 3 is the compiler-optimized expression for var_5c % 4
```

---

## 2. Case Study: Deconstructing the XORnado Binary

### The Decompiled Snippet (Binary Ninja)
```c
__builtin_strncpy(&var_4e, "womp", 6);

while (var_5c < strlen(rax_2)) {
    int32_t temp0_1 = HIGHD(var_5c);
    int32_t temp1_1 = LOWD(var_5c);
    uint32_t rdx_2 = temp0_1 >> 0x1e;
    rax_2[var_5c] ^= *(&var_4e + ((temp1_1 + rdx_2) & 3));
    var_5c += 1;
}
```

### Forensic Translation to Idiomatic C
By stripping away the decompiler's internal naming artifacts:
1. `var_4e`: A local char buffer holding string `"womp"`.
2. `var_5c`: Loop index variable `i` (initialized to 0).
3. `rax_2`: The user input or ciphertext buffer pointer `buf`.
4. `((temp1_1 + rdx_2) & 3)`: Simplified directly to `i % 4` (cycling through `"womp"`).

**Reconstructed High-Level C Code:**
```c
char key[] = "womp";
for (size_t i = 0; i < strlen(buf); i++) {
    buf[i] ^= key[i % 4];
}
```
**Conclusion:** What looked like intimidating compiler arithmetic was simply a 4-byte repeating-key XOR loop!

---

## 3. Systematic Reverse Engineering Checklist

```
[ New Binary Target ]
          │
          ▼
[ Phase 1: Security Properties Check ]
  • Run: `checksec --file=target`
    - Canary: Stack smashing protection
    - NX: Non-executable stack
    - PIE: Position Independent Executable
    - RELRO: Relocation Read-Only
          │
          ▼
[ Phase 2: String & Symbol Discovery ]
  • Run: `strings -a -t x target`
  • Look for flag wrappers (`flag{`), error strings ("Access Denied", "Try again"), and debug symbols.
          │
          ▼
[ Phase 3: Decompiler Triage (Ghidra / Binary Ninja) ]
  • Open target in decompiler.
  • Locate `main` or symbol table entry.
  • Rename variables (`var_4e` -> `key`, `var_5c` -> `i`).
  • Re-type variables: right-click and set `char*` or `struct` types.
          │
          ▼
[ Phase 4: Dynamic Validation ]
  • Run inside GDB: set breakpoints at comparison instructions (`cmp`, `test`).
  • Inspect registers: `info registers`, `x/s $rax`, `x/16xb $rsp`.
```

---

## 4. Defensive & Real-World Relevance

- **Malware Analysis:** Reverse engineering decompiles obfuscated loaders, trojans, and ransomware to discover hardcoded C2 IP addresses, encryption algorithms, and mutex names for threat intelligence.
- **Vulnerability Assessment:** Security researchers audit closed-source enterprise software (embedded firmware, IoT binaries, operating system drivers) to detect memory safety flaws and logic bugs.
- **Intellectual Property Protection:** Software developers apply obfuscators (e.g., OLLVM, Tigress) to introduce fake control-flow branches and flatten basic blocks, making decompiled outputs harder for attackers to read.
