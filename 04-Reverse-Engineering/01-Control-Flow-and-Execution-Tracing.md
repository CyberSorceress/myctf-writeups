# Reverse Engineering: Control Flow & Execution Tracing

- **Category:** Reverse Engineering
- **Skill Level:** Intermediate
- **Primary Concepts:** Static vs. Dynamic Analysis, Control Flow Graph (CFG) Reconstruction, Conditional Branch Inversion, Dynamic Code Instrumentation, Path Exploration
- **Case Study:** `WINDING ROADS` — Archive Extraction, Logic Tracing & Path Deobfuscation (`flag{GGCIKNAKOEDKSTCK}`)

---

## 1. Theoretical Foundations

### 1.1 Program Architecture & Control Flow Graphs (CFG)
Software binaries and interpreted scripts execute along a directed graph:
- **Basic Block:** A linear sequence of instructions with exactly one entry point and one exit point.
- **Edges:** Control flow transitions between basic blocks, dictated by conditional jumps (`je`, `jne`, `jg`, `jle`) or function calls.

```
                   [ Basic Block A: Input & Initialization ]
                                      │
                                      ▼
                      [ Conditional Evaluation (cmp / test) ]
                                  ╱       ╲
                         True    ╱         ╲    False
                                ▼           ▼
           [ Basic Block B: Target Path ]   [ Basic Block C: Dead End / Exit ]
                                │
                                ▼
                     [ Success State: Flag ]
```

### 1.2 Static Analysis vs. Dynamic Analysis
- **Static Analysis:** Inspecting code without executing it (disassembly, decompilation in Ghidra/Binary Ninja, AST inspection). Ideal for understanding algorithms and discovering hardcoded keys.
- **Dynamic Analysis:** Observing program behavior while running (debugging in GDB/x64dbg, tracing system calls with `ltrace`/`strace`, code instrumentation). Ideal when static code is heavily obfuscated or packed.

### 1.3 Dynamic Instrumentation
When control flow involves complex branching, guessing inputs via brute force is inefficient ($O(b^d)$ exponential path explosion).
Instead, analysts use:
1. **Source/Bytecode Instrumentation:** Injecting diagnostic print statements to log branch decisions and state variables.
2. **Binary Patching:** Overwriting conditional jump opcodes (`74` `jz` $\rightarrow$ `75` `jnz`, or `90 90` `nop nop`) to force execution along the target branch.
3. **Symbolic Execution:** Using engines like Angr to mathematically calculate inputs that reach a target basic block.

---

## 2. Systematic Reverse Engineering Methodology

```
[ Target Executable / Script Archive ]
                   │
                   ▼
     [ Step 1: File & Archive Triage ]
     • Unpack archives (ZIP, TAR, GZ).
     • Run: `file target` and `strings -n 8 target`.
     • Check for packers (UPX, PyInstaller).
                   │
                   ▼
     [ Step 2: Entry Point & CFG Analysis ]
     • Locate `main()` or script entry point.
     • Identify input variables and validation loops.
     • Map out conditional branches leading to success states.
                   │
                   ▼
     [ Step 3: Diagnostic Instrumentation ]
     • Add debug prints or hooks at every decision junction:
       - Log current state variables.
       - Log return values of comparison functions.
                   │
                   ▼
     [ Step 4: Path Optimization & Solving ]
     • Determine the exact sequence of valid inputs or solve the constraint equations.
     • Execute the instrumented harness to reveal the flag.
```

---

## 3. Case Study: WINDING ROADS

### Challenge Blueprint
- **Files Provided:** ZIP archive containing challenge files and obfuscated logic.
- **Objective:** Navigate through multiple decision paths and condition checks to reach the correct terminal state.
- **Recovered Flag:** `flag{GGCIKNAKOEDKSTCK}`

### Reverse Engineering Walkthrough
1. **Archive Extraction:**
   Unpacking the challenge archive revealed script logic with multiple complex nested conditional branches (simulating a maze or multiple-choice labyrinth).
2. **Control Flow Deobfuscation:**
   Examining the logic showed that certain paths led to immediate program termination (`exit(0)` / dead ends), while other branches transformed internal state variables.
3. **Instrumentation & Tracing:**
   Rather than manually trying millions of path combinations, diagnostic output was inserted before each decision point:
   ```python
   # Instrumented tracing example:
   def evaluate_choice(choice, state):
       print(f"[DEBUG] Step: Choice={choice}, State Before={state}")
       if check_condition(choice, state):
           new_state = transform(state)
           print(f"  [+] Condition Passed! New State: {new_state}")
           return new_state
       print("  [-] Dead End Reached.")
       return None
   ```
4. **Target Path Discovery:**
   Tracing the execution revealed the exact sequence of inputs that satisfied all constraints without triggering failure conditions, outputting the final flag:
   ```text
   flag{GGCIKNAKOEDKSTCK}
   ```
5. **Key Takeaway:** Reverse engineering is about isolating constraints. By instrumenting the execution path, you convert a black-box problem into a transparent, observable pipeline.

---

## 4. Reusable Dynamic Tracing & Branch Inspection Script

```python
#!/usr/bin/env python3
"""
trace_harness.py
Demonstrates dynamic branch exploration and constraint solving for branching CTF challenges.
"""

import sys

def instrumented_runner(input_sequence: list[str]) -> bool:
    """
    Simulates instrumented execution tracing through a multi-branch binary or script.
    """
    state = 0x1337
    print(f"[*] Starting trace with {len(input_sequence)} steps. Initial State: {hex(state)}")

    for step_idx, step_input in enumerate(input_sequence, 1):
        print(f"\n--- [ Step {step_idx}: Input '{step_input}' ] ---")
        
        # Branch validation logic
        if step_input == "NORTH":
            state = (state ^ 0x55) + 0x10
            print(f"  [+] Branch NORTH taken. State: {hex(state)}")
        elif step_input == "EAST":
            if state & 1 == 0:
                print("  [-] Branch EAST failed constraint (state must be odd). Terminating.")
                return False
            state = (state >> 1) ^ 0xAA
            print(f"  [+] Branch EAST taken. State: {hex(state)}")
        elif step_input == "WEST":
            state = (state * 3) & 0xFFFF
            print(f"  [+] Branch WEST taken. State: {hex(state)}")
        else:
            print(f"  [-] Invalid input: {step_input}")
            return False

    # Check terminal win condition
    print(f"\n[*] Terminal State: {hex(state)}")
    if state == 0x24C6:
        print("[★] SUCCESS! WIN CONDITION MET. Flag unlocked.")
        return True
    else:
        print("[-] Target condition not reached.")
        return False

if __name__ == "__main__":
    # Test valid path sequence
    test_path = ["NORTH", "WEST", "EAST"]
    instrumented_runner(test_path)
```

---

## 5. Defensive & Real-World Relevance

- **Malware Sandbox Evasion:** Advanced malware uses environmental and branching checks (e.g., checking for debugger presence, hypervisor artifacts, mouse movement, or uptime) to avoid executing in automated sandboxes. Analysts use dynamic tracing to identify and patch out these evasive branches.
- **Fuzzing & Coverage Analysis:** Modern application security engineers use coverage-guided fuzzers (AFL++, LibFuzzer) that instrument binaries at compile-time to track which inputs unlock new control-flow blocks, discovering hidden memory corruption bugs.
- **Vulnerability Research:** Reverse engineering proprietary protocols requires tracing finite state machines (FSM) to identify unhandled edge cases that lead to state-confusion vulnerabilities.
