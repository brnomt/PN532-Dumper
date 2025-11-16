#!/usr/bin/env python3
import serial
import time
from adafruit_pn532.uart import PN532_UART
from adafruit_pn532.adafruit_pn532 import MIFARE_CMD_AUTH_A

# ================================
# CONFIGURACIÓN PN532
# ================================
PORT = "COM5"
BAUD = 115200

# Tamaño estándar MIFARE Classic 1K = 16 sectores
SECTORS = 16
BLOCKS_PER_SECTOR = [4] * 32  # si fuera 4K cámbialo

# ================================
# CARGAR KEYS DESDE ARCHIVO
# ================================
def load_keys(filepath="./keys.txt"):
    keys = {}
    with open(filepath, "r") as f:
        for line in f:
            if not line.strip():
                continue
            parts = line.strip().split(",")
            sector = int(parts[0].strip())
            key_a = parts[1].strip().replace(" ", "")
            keys[sector] = bytes.fromhex(key_a)
    return keys


# ================================
# LEER BLOQUE AUTENTICANDO CON KEY A
# ================================
def read_block(pn532, uid, block_number, key_a):
    if not pn532.mifare_classic_authenticate_block(uid, block_number, MIFARE_CMD_AUTH_A, key_a):
        print(f"[!] Error autenticando bloque {block_number}")
        return None
    data = pn532.mifare_classic_read_block(block_number)
    return data


# ================================
# GENERAR ORDEN DE BLOQUES X DUMP
# ================================
def get_mfc_block_order():
    order = []
    for sector in range(16):
        base = sector * 4
        order += [base + 0, base + 1, base + 2, base + 3]
    return order


# ================================
# MAIN
# ================================
def main():
    print("[*] Iniciando PN532...")
    ser = serial.Serial(PORT, baudrate=BAUD, timeout=1)
    pn532 = PN532_UART(ser, debug=False)

    # Entrar en modo SAM
    pn532.SAM_configuration()

    print("[*] Cargando keys...")
    keys = load_keys("keys.txt")

    print("[*] Acerca una tarjeta...")
    uid = None
    while uid is None:
        uid = pn532.read_passive_target(timeout=0.5)
    print(f"[OK] UID detectado: {uid.hex()}")

    # Crear buffer de dump
    dump_data = bytearray()

    block_order = get_mfc_block_order()

    # ================================
    # LEER TODOS LOS BLOQUES
    # ================================
    for block in block_order:
        sector = block // 4

        if sector not in keys:
            print(f"[!] No hay key A para sector {sector}, usando FF FF FF FF FF FF")
            key_a = bytes.fromhex("FFFFFFFFFFFF")
        else:
            key_a = keys[sector]

        print(f"[*] Leyendo sector {sector}, bloque {block}")

        data = read_block(pn532, uid, block, key_a)
        if data is None:
            data = bytes([0x00] * 16)  # bloque vacío si falla lectura

        dump_data.extend(data)
        time.sleep(0.05)

    # ================================
    # GUARDAR ARCHIVO
    # ================================
    filename = "card_dump.mfd"
    with open(filename, "wb") as f:
        f.write(dump_data)

    print(f"[OK] Dump guardado como {filename}")
    print(f"Tamaño: {len(dump_data)} bytes")


# ================================
# MAIN ENTRY
# ================================
if __name__ == "__main__":
    main()
