#!/usr/bin/env python3
import sys
import struct


def is_ascii(data):
    return all(32 <= b <= 126 or b in (10, 13) for b in data)


def is_value_block(data):
    # Formato conocido:
    # [value (4 bytes)] [~value (4 bytes)] [value (4 bytes)] [addr] [~addr] [addr] [~addr]
    if len(data) != 16:
        return False
    v1 = data[0:4]
    v2 = data[4:8]
    v3 = data[8:12]
    addr = data[12]
    if v1 == v3 and all((~x & 0xFF) == y for x, y in zip(v1, v2)):
        return True
    return False


def decode_access_bits(ab):
    c1 = ((ab >> 0) & 1, (ab >> 4) & 1, (ab >> 8) & 1)
    c2 = ((ab >> 1) & 1, (ab >> 5) & 1, (ab >> 9) & 1)
    c3 = ((ab >> 2) & 1, (ab >> 6) & 1, (ab >> 10) & 1)

    result = []
    for i in range(3):
        result.append((c1[i], c2[i], c3[i]))
    return result


def analyze_trailer(block):
    key_a = block[0:6]
    access_bits = block[6:10]
    key_b = block[10:16]

    # Los access bits se codifican en los nibbles superiores
    ab = struct.unpack(">I", access_bits)[0]

    # Extraer C1,C2,C3
    c = decode_access_bits(ab)

    # Ver si Key B es legible
    key_b_readable = any(b != 0x00 for b in key_b)

    return key_a, access_bits, key_b, c, key_b_readable


def analyze_dump(data):
    size = len(data)
    print(f"[+] Dump size: {size} bytes")

    if size == 1024:
        print("[+] Detected MIFARE Classic 1K (16 sectors)")
        sector_counts = [4] * 16
    elif size == 4096:
        print("[+] Detected MIFARE Classic 4K (40 sectors)")
        sector_counts = [4] * 32 + [16] * 8
    else:
        print("[-] Unknown dump size. Must be 1024 or 4096 bytes.")
        return

    offset = 0
    sector_id = 0

    for blocks in sector_counts:
        print("\n======================================")
        print(f"Sector {sector_id} ({blocks} blocks)")
        print("======================================")

        for i in range(blocks):
            block = data[offset:offset+16]
            block_id = offset // 16

            print(f"\n  Block {block_id}:")
            print(f"    Hex: {block.hex()}")

            # Sector trailer
            if i == blocks - 1:
                print("    Type: Sector Trailer")

                key_a, ab, key_b, c, kb_vis = analyze_trailer(block)

                print(f"    Key A: {key_a.hex()}")
                print(f"    Access bits: {ab.hex()}")
                print(f"    Key B: {key_b.hex()} {'(visible)' if kb_vis else '(hidden?)'}")
                print(f"    C-bits: {c}")

            else:
                # Data block
                if is_value_block(block):
                    print("    Type: Value Block")
                    value = struct.unpack("<i", block[0:4])[0]
                    print(f"    Value: {value}")
                else:
                    print("    Type: Data Block")

                if is_ascii(block):
                    print(f"    ASCII: '{block.decode(errors='ignore').strip()}'")

            offset += 16
        sector_id += 1


def main():
    if len(sys.argv) < 2:
        print("Uso: python analyze_mfc_dump.py card_dump.mfd")
        return

    path = sys.argv[1]
    with open(path, "rb") as f:
        data = f.read()

    analyze_dump(data)


if __name__ == "__main__":
    main()
