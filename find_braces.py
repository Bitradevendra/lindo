with open("/mnt/c/Users/iamir/Downloads/lindo/crates/exe2deb-core/src/engines/native_swap.rs") as f:
    lines = f.readlines()

# Look at lines 584-976 (1-indexed)
for i in range(583, 976):
    line = lines[i]
    stripped = line.lstrip()
    if stripped.startswith("}"):
        print(f"Line {i+1}: {line.rstrip()}")
