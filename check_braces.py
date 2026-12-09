import sys

with open("/mnt/c/Users/iamir/Downloads/lindo/crates/exe2deb-core/src/engines/native_swap.rs") as f:
    lines = f.readlines()

brace_count = 0
in_function = False
func_start = 0
for i, line in enumerate(lines):
    if "fn extract_dotnet_payload" in line:
        in_function = True
        func_start = i
        print(f"Found function at line {i+1}")
    if in_function:
        for ch in line:
            if ch == "{":
                brace_count += 1
            elif ch == "}":
                brace_count -= 1
        print(f"Line {i+1}: brace_count={brace_count}, line={line.rstrip()[:60]}")
        # Only start checking after we've seen the opening brace of the function body
        if brace_count > 0 and i > func_start:
            if brace_count < 0:
                print(f"NEGATIVE BRACE COUNT at line {i+1}: {line.rstrip()}")
                break
            if brace_count == 0:
                print(f"Function ends at line {i+1}: {line.rstrip()}")
                break