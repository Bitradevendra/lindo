import sys

with open("/mnt/c/Users/iamir/Downloads/lindo/crates/exe2deb-core/src/engines/native_swap.rs") as f:
    lines = f.readlines()

# Look at lines 870-980 (0-indexed: 869-979)
for i in range(869, 980):
    line = lines[i]
    for ch in line:
        if ch in "{}":
            print(f"Line {i+1}: brace={ch}, count=", end="")
            # Count braces up to this line
            count = 0
            for j in range(870, i+2):  # from line 871 to current line
                for c in lines[j-1]:
                    if c == "{":
                        count += 1
                    elif c == "}":
                        count -= 1
            print(f"{count}, line={lines[i].rstrip()[:80]}")