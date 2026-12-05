# -*- coding: utf-8 -*-
"""
GTA VI / VIctory offline wallet editor.
Reads a VIctory provider ZIP, changes a selected wallet cash value, and adds a new
provider revision without overwriting the source archive.
Requires Python 3.10+, cryptography, lz4 and Tkinter.
"""
from __future__ import annotations

import json
import os
import re
import struct
import tempfile
import zipfile
from pathlib import Path
from tkinter import Tk, StringVar, END, filedialog, messagebox, ttk

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import lz4.block

# GTA VI ASAV v2 story-save format constants (public format research).
HDR = 0x170
TAG_SIZE = 32
SAVE_KEY = bytes.fromhex("76a15074d1daeea87a1d19efac61e8bab3cce5a19658c5f5cb998d2261919eb2")
INITIAL_COUNTER = bytes.fromhex("6370edc3c58aa56eaac4550b68556e06")
INNER_STATE = (0x4710EAAA, 0x037CCC2C, 0x6F0951E4, 0xF47E5CAB,
               0x4336B48A, 0xD406CCBD, 0xFFB06142, 0x3AB12B69)
OUTER_STATE = (0x249F1D72, 0x38AF7FB4, 0xFB751A8B, 0x18CC9974,
               0x1983CA88, 0x9600194A, 0x1F423665, 0x81B17751)

# currency_cash in wallet / slotid_currency_cash_20000
MONEY_ITEM = 0x7C407083
WALLET_SLOT = 0xF8248DC6
CASH_MAX = 20_000
SEC_INV = "$0xd3f59a5e"
SEC_STAT = "$0x0635cbd9"
INV_ARRAY = "$0x789bdd41"
MAIN = "$0xfc8f2620"
ITEMS = "$0xbe8e255c"
SLOTS = "$0x12ae4287"
QUANTITIES = "$0xe3fead7a"
STAT_GROUP = "$0x97232209"
STAT_BASES = "$0x92f37a48"
STAT_OWNERS = "$0x46be9d78"
STAT_VALUES = "$0x450ce2f0"
BASE_NAMES = "$0x50983a95"
STATS_CASH_NAME = "moneyownednowpocket"
STATS_TOTAL_NAME = "moneyownednow"


class SaveError(Exception):
    pass


def joaat_signed(data: bytes, seed: int = 0) -> int:
    x = seed
    for c in data:
        if c > 127:
            c -= 256
        x = (x + c) & 0xFFFFFFFF
        x = (x + (x << 10)) & 0xFFFFFFFF
        x ^= x >> 6
    x = (x + (x << 3)) & 0xFFFFFFFF
    x ^= x >> 11
    return (x + (x << 15)) & 0xFFFFFFFF


def joaat_name(name: str) -> int:
    x = 0
    for c in name.encode("ascii"):
        x = (x + c) & 0xFFFFFFFF
        x = (x + (x << 10)) & 0xFFFFFFFF
        x ^= x >> 6
    x = (x + (x << 3)) & 0xFFFFFFFF
    x ^= x >> 11
    return (x + (x << 15)) & 0xFFFFFFFF


def sha256_compress(state, block):
    # SHA-256 round constants are declared exactly below to keep the compression function self-contained.
    k = (
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    )
    w = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        x, y = w[i - 15], w[i - 2]
        s0 = ((x >> 7) | (x << 25)) ^ ((x >> 18) | (x << 14)) ^ (x >> 3)
        s1 = ((y >> 17) | (y << 15)) ^ ((y >> 19) | (y << 13)) ^ (y >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF)
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        s1 = (((e >> 6) | (e << 26)) ^ ((e >> 11) | (e << 21)) ^ ((e >> 25) | (e << 7))) & 0xFFFFFFFF
        ch = (e & f) ^ (~e & g)
        t1 = (h + s1 + ch + k[i] + w[i]) & 0xFFFFFFFF
        s0 = (((a >> 2) | (a << 30)) ^ ((a >> 13) | (a << 19)) ^ ((a >> 22) | (a << 10))) & 0xFFFFFFFF
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (s0 + maj) & 0xFFFFFFFF
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & 0xFFFFFFFF, c, b, a, (t1 + t2) & 0xFFFFFFFF
    return [(v + q) & 0xFFFFFFFF for v, q in zip(state, (a, b, c, d, e, f, g, h))]


def sha256_resume(initial_state, message: bytes) -> bytes:
    total = 64 + len(message)
    padded = message + b"\x80" + b"\0" * ((56 - (total + 1) % 64) % 64)
    padded += ((total * 8) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "big")
    state = list(initial_state)
    for off in range(0, len(padded), 64):
        state = sha256_compress(state, padded[off:off + 64])
    return b"".join(v.to_bytes(4, "big") for v in state)


def integrity_tag(covered: bytes) -> bytes:
    inner = sha256_resume(INNER_STATE, covered)
    return sha256_resume(OUTER_STATE, inner)


def header_checksum(header: bytes) -> int:
    h = bytearray(header[:HDR])
    h[0x160:0x164] = b"\0\0\0\0"
    return joaat_signed(bytes(h), 0x4BF672ED)


def read_asav_header(raw: bytes) -> dict:
    if len(raw) < HDR or raw[:4] != b"ASAV":
        raise SaveError("Это не ASAV-сохранение.")
    version, kind, mode, flags, hsize, clear, decoded = struct.unpack_from("<7I", raw, 4)
    if hsize != HDR or version != 2 or kind != 1 or mode != 3 or flags != 0x180:
        raise SaveError("Неподдерживаемый тип ASAV (ожидался Xbox/VIctory story save v2).")
    end = struct.unpack_from("<I", raw, 0x168)[0]
    if end > len(raw) or end < HDR + TAG_SIZE + 16:
        raise SaveError("Повреждённая длина ASAV.")
    if struct.unpack_from("<I", raw, 0x160)[0] != header_checksum(raw[:HDR]):
        raise SaveError("Не совпала контрольная сумма заголовка ASAV.")
    title = raw[0x28:0x128].decode("utf-16-le", "replace").split("\0", 1)[0]
    slot = raw[0x128:0x150].split(b"\0", 1)[0].decode("ascii", "replace")
    return {"end": end, "clear": clear, "decoded": decoded, "title": title, "slot": slot}


def validate_jsav(jsav: bytes):
    if len(jsav) < 16 or jsav[:4] != b"JSAV":
        raise SaveError("Неверная сигнатура JSAV.")
    _magic, version, ncode, nscript = struct.unpack_from("<4sIII", jsav, 0)
    if version != 3 or ncode > 4096 or nscript > 4096 or ncode + nscript == 0:
        raise SaveError("Неподдерживаемая версия или индекс JSAV.")
    count = ncode + nscript
    index_end = 16 + 20 * count
    if index_end > len(jsav):
        raise SaveError("Обрезан индекс JSAV.")
    for i in range(count):
        block_hash, flags, reserved, offset, size = struct.unpack_from("<5I", jsav, 16 + 20 * i)
        if offset < index_end or size == 0 or offset + size > len(jsav):
            raise SaveError(f"Неверный диапазон блока JSAV #{i}.")
        try:
            block = json.loads(jsav[offset:offset + size].decode("utf-8"))
            outer = next(iter(block.values()))
            actual = next(iter(outer))
        except Exception as exc:
            raise SaveError(f"Не удалось прочитать блок JSAV #{i}: {exc}")
        if actual != f"$0x{block_hash:08x}":
            raise SaveError(f"Индекс JSAV не совпадает с блоком #{i}.")
    body_at = jsav.find(b'{"CodeSaveBlocks":[')
    if body_at < 0:
        raise SaveError("Не найден JSON body в JSAV.")
    body = jsav[body_at:].rstrip(b"\0")
    doc = json.loads(body.decode("utf-8"))
    if len(doc.get("CodeSaveBlocks", [])) != ncode or len(doc.get("ScriptSaveBlocks", [])) != nscript:
        raise SaveError("Количество блоков JSAV не совпадает с JSON.")
    return body, doc


def decrypt_asav(raw: bytes):
    h = read_asav_header(raw)
    raw = raw[:h["end"]]
    if integrity_tag(raw[:-TAG_SIZE]) != raw[-TAG_SIZE:]:
        raise SaveError("Не совпала контрольная подпись ASAV.")
    ciphertext = raw[HDR:-TAG_SIZE]
    decryptor = Cipher(algorithms.AES(SAVE_KEY), modes.CTR(INITIAL_COUNTER)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    pad = padded[-1]
    if pad < 1 or pad > 16 or padded[-pad:] != bytes([pad]) * pad:
        raise SaveError("Не прошла проверка AES/PKCS7.")
    compressed = padded[:-pad]
    if HDR + len(compressed) != h["clear"]:
        raise SaveError("Размер LZ4-блока не совпадает с заголовком.")
    jsav = lz4.block.decompress(compressed, uncompressed_size=h["decoded"] - HDR)
    if HDR + len(jsav) != h["decoded"] or jsav[:4] != b"JSAV":
        raise SaveError("Не прошла проверка JSAV.")
    body, doc = validate_jsav(jsav)
    return doc, h, body, jsav


def unwrap(v):
    if isinstance(v, dict) and "$data" in v:
        return v["$data"]
    return v


def find_inventory_section(doc):
    for group in ("CodeSaveBlocks", "ScriptSaveBlocks"):
        for block in doc.get(group, []):
            for outer in block.values():
                if isinstance(outer, dict) and SEC_INV in outer:
                    section = outer[SEC_INV]
                    if isinstance(section, dict) and INV_ARRAY in section:
                        return section
    raise SaveError("В сохранении не найден блок инвентаря.")


def find_stats_section(doc):
    for group in ("CodeSaveBlocks", "ScriptSaveBlocks"):
        for block in doc.get(group, []):
            for outer in block.values():
                if isinstance(outer, dict) and SEC_STAT in outer:
                    return outer[SEC_STAT]
    return None


def get_cash_row(inv, allow_missing=False):
    main = inv.get(MAIN)
    if not isinstance(main, dict):
        if allow_missing:
            return None
        raise SaveError("В инвентаре нет основной таблицы.")
    item_ids, slots, quantities = (unwrap(main.get(k)) for k in (ITEMS, SLOTS, QUANTITIES))
    if not all(isinstance(a, list) for a in (item_ids, slots, quantities)):
        if allow_missing:
            return None
        raise SaveError("Не найдены массивы инвентаря.")
    if not (len(item_ids) == len(slots) == len(quantities)):
        raise SaveError("Массивы инвентаря имеют разную длину.")
    rows = [i for i, (item, slot) in enumerate(zip(item_ids, slots))
            if (int(item) & 0xFFFFFFFF) == MONEY_ITEM and (int(slot) & 0xFFFFFFFF) == WALLET_SLOT]
    if not rows:
        if allow_missing:
            return None
        raise SaveError("В выбранном персонаже не найден кошелёк.")
    if len(rows) != 1:
        raise SaveError("В кошельке найдено несколько подходящих записей; безопасное редактирование остановлено.")
    return rows[0], int(quantities[rows[0]])


def set_wrapped_array(main, key, index, value):
    holder = main[key]
    arr = unwrap(holder)
    arr[index] = value
    if isinstance(holder, dict):
        holder["$data"] = arr
    else:
        main[key] = arr


def joaat_hashes(vals):
    return [int(x) & 0xFFFFFFFF for x in vals]


def update_stat_mirrors(doc, inv_index, old_cash, new_cash):
    stats = find_stats_section(doc)
    if not isinstance(stats, dict) or STAT_GROUP not in stats:
        return ["Внимание: блок статистики не найден; изменён только кошелёк."]
    group = stats[STAT_GROUP]
    names = unwrap(stats.get(BASE_NAMES, []))
    if not isinstance(names, list):
        return ["Внимание: таблица имён статистики не найдена; изменён только кошелёк."]
    name_hashes = joaat_hashes(names)
    pocket_index = next((i for i, h in enumerate(name_hashes) if h == joaat_name(STATS_CASH_NAME)), None)
    total_index = next((i for i, h in enumerate(name_hashes) if h == joaat_name(STATS_TOTAL_NAME)), None)
    bases = unwrap(group.get(STAT_BASES, []))
    owners = unwrap(group.get(STAT_OWNERS, []))
    values = unwrap(group.get(STAT_VALUES, []))
    if not all(isinstance(a, list) for a in (bases, owners, values)) or not (len(bases) == len(owners) == len(values)):
        return ["Внимание: структура статистики отличается; изменён только кошелёк."]
    warnings = []
    owner = inv_index + 1
    pocket_rows = [i for i, (b, o) in enumerate(zip(bases, owners))
                   if pocket_index is not None and (int(b) & 0xFFFFFFFF) == pocket_index and int(o) == owner]
    if len(pocket_rows) == 1 and int(values[pocket_rows[0]]) == old_cash:
        values[pocket_rows[0]] = new_cash
    elif pocket_rows:
        warnings.append("Статистика кошелька не совпадала со старым балансом; её не менял.")
    else:
        warnings.append("Строка статистики кошелька не найдена; изменён только кошелёк.")
    total_rows = [i for i, (b, o) in enumerate(zip(bases, owners))
                  if total_index is not None and (int(b) & 0xFFFFFFFF) == total_index and int(o) == owner]
    if len(total_rows) == 1 and int(values[total_rows[0]]) >= old_cash:
        values[total_rows[0]] = int(values[total_rows[0]]) - old_cash + new_cash
    elif total_rows:
        warnings.append("Сводная статистика не совпадала с ожидаемой; её не менял.")
    return warnings


def patch_document(doc, inv_index: int, new_cash: int):
    if isinstance(new_cash, bool) or not isinstance(new_cash, int) or not 0 <= new_cash <= CASH_MAX:
        raise SaveError(f"Сумма должна быть целым числом от 0 до {CASH_MAX}.")
    section = find_inventory_section(doc)
    inventories = section[INV_ARRAY]
    if not isinstance(inventories, list) or not 0 <= inv_index < min(2, len(inventories)):
        raise SaveError("В сохранении не найден выбранный персонаж.")
    row, old_cash = get_cash_row(inventories[inv_index])
    main = inventories[inv_index][MAIN]
    if old_cash == new_cash:
        return old_cash, []
    set_wrapped_array(main, QUANTITIES, row, new_cash)
    warnings = update_stat_mirrors(doc, inv_index, old_cash, new_cash)
    return old_cash, warnings


class JsonNode:
    __slots__ = ("kind", "start", "end", "value", "props", "items")
    def __init__(self, kind, start, end, value=None, props=None, items=None):
        self.kind, self.start, self.end = kind, start, end
        self.value, self.props, self.items = value, props or [], items or []


_JSON_DECODER = json.JSONDecoder()


def parse_json_node(text, pos=0):
    while pos < len(text) and text[pos] in " \t\r\n":
        pos += 1
    start = pos
    if pos >= len(text):
        raise SaveError("JSON неожиданно закончился.")
    if text[pos] == "{":
        pos += 1
        props = []
        while True:
            while pos < len(text) and text[pos] in " \t\r\n,":
                pos += 1
            if pos < len(text) and text[pos] == "}":
                return JsonNode("object", start, pos + 1, props=props), pos + 1
            key, pos = _JSON_DECODER.raw_decode(text, pos)
            if not isinstance(key, str):
                raise SaveError("Некорректный ключ JSON.")
            while pos < len(text) and text[pos] in " \t\r\n":
                pos += 1
            if pos >= len(text) or text[pos] != ":":
                raise SaveError("Некорректный объект JSON.")
            value, pos = parse_json_node(text, pos + 1)
            props.append((key, value))
    if text[pos] == "[":
        pos += 1
        items = []
        while True:
            while pos < len(text) and text[pos] in " \t\r\n,":
                pos += 1
            if pos < len(text) and text[pos] == "]":
                return JsonNode("array", start, pos + 1, items=items), pos + 1
            value, pos = parse_json_node(text, pos)
            items.append(value)
    value, end = _JSON_DECODER.raw_decode(text, pos)
    kind = "number" if isinstance(value, (int, float)) and not isinstance(value, bool) else "scalar"
    return JsonNode(kind, start, end, value=value), end


def node_prop(node, key):
    if node.kind != "object":
        raise SaveError(f"Ожидался JSON-объект для {key}.")
    matches = [v for k, v in node.props if k == key]
    if len(matches) != 1:
        raise SaveError(f"Поле {key} отсутствует или неоднозначно.")
    return matches[0]


def node_array(node, key=None):
    if key is not None:
        node = node_prop(node, key)
    if node.kind == "object":
        node = node_prop(node, "$data")
    if node.kind != "array":
        raise SaveError(f"Ожидался JSON-массив {key or ''}.")
    return node.items


def node_scalar(node):
    if node.kind not in ("number", "scalar"):
        raise SaveError("Ожидалось числовое значение в JSON.")
    return node.value


def find_block_node(root_node, section_key):
    for group_name in ("CodeSaveBlocks", "ScriptSaveBlocks"):
        group = node_prop(root_node, group_name)
        for block in group.items:
            if block.kind != "object":
                continue
            for outer_key, outer in block.props:
                if outer.kind == "object":
                    if any(k == section_key for k, _ in outer.props):
                        return node_prop(outer, section_key)
    raise SaveError(f"Не найден раздел {section_key}.")


def add_replacement(replacements, text, node, value):
    if node.kind != "number" or isinstance(node.value, bool):
        raise SaveError("Нельзя безопасно заменить нечисловое поле.")
    replacements.append((node.start, node.end, str(int(value))))


def patch_body_preserving_keys(body: bytes, inv_index: int, new_cash: int):
    if not isinstance(new_cash, int) or isinstance(new_cash, bool) or not 0 <= new_cash <= CASH_MAX:
        raise SaveError(f"Сумма должна быть целым числом от 0 до {CASH_MAX}.")
    text = body.decode("utf-8")
    root, end = parse_json_node(text)
    if text[end:].strip():
        raise SaveError("После JSON найдены лишние данные.")
    inv_section = find_block_node(root, SEC_INV)
    inventories = node_array(inv_section, INV_ARRAY)
    if not 0 <= inv_index < min(2, len(inventories)):
        raise SaveError("В сохранении не найден выбранный персонаж.")
    inventory = inventories[inv_index]
    main = node_prop(inventory, MAIN)
    item_ids = node_array(main, ITEMS)
    slots = node_array(main, SLOTS)
    quantities = node_array(main, QUANTITIES)
    if not (len(item_ids) == len(slots) == len(quantities)):
        raise SaveError("Массивы инвентаря имеют разную длину.")
    rows = []
    for i, (it, sl) in enumerate(zip(item_ids, slots)):
        if (int(node_scalar(it)) & 0xFFFFFFFF) == MONEY_ITEM and (int(node_scalar(sl)) & 0xFFFFFFFF) == WALLET_SLOT:
            rows.append(i)
    if len(rows) != 1:
        raise SaveError("Кошелёк не найден однозначно; файл не изменён.")
    row = rows[0]
    old_cash = int(node_scalar(quantities[row]))
    if old_cash == new_cash:
        raise SaveError("В кошельке уже указана такая сумма.")
    replacements = []
    add_replacement(replacements, text, quantities[row], new_cash)
    warnings = []

    # Keep the character's wallet statistic and combined money statistic in step where they match.
    try:
        stats = find_block_node(root, SEC_STAT)
        group = node_prop(stats, STAT_GROUP)
        names = [int(node_scalar(x)) & 0xFFFFFFFF for x in node_array(stats, BASE_NAMES)]
        pocket_index = next((i for i, h in enumerate(names) if h == joaat_name(STATS_CASH_NAME)), None)
        total_index = next((i for i, h in enumerate(names) if h == joaat_name(STATS_TOTAL_NAME)), None)
        bases = node_array(group, STAT_BASES)
        owners = node_array(group, STAT_OWNERS)
        values = node_array(group, STAT_VALUES)
        if not (len(bases) == len(owners) == len(values)):
            raise SaveError("Длины массивов статистики не совпадают.")
        owner = inv_index + 1
        pocket_rows = [i for i, (b, o) in enumerate(zip(bases, owners))
                       if pocket_index is not None and (int(node_scalar(b)) & 0xFFFFFFFF) == pocket_index
                       and int(node_scalar(o)) == owner]
        pocket_moved = False
        if len(pocket_rows) == 1 and int(node_scalar(values[pocket_rows[0]])) == old_cash:
            add_replacement(replacements, text, values[pocket_rows[0]], new_cash)
            pocket_moved = True
        elif pocket_rows:
            warnings.append("Статистика кошелька не совпадала со старым балансом; оставлена без изменений.")
        else:
            warnings.append("Строка статистики кошелька не найдена; изменён только кошелёк.")

        total_rows = [i for i, (b, o) in enumerate(zip(bases, owners))
                      if total_index is not None and (int(node_scalar(b)) & 0xFFFFFFFF) == total_index
                      and int(node_scalar(o)) == owner]
        if pocket_moved and len(total_rows) == 1 and int(node_scalar(values[total_rows[0]])) >= old_cash:
            old_total = int(node_scalar(values[total_rows[0]]))
            add_replacement(replacements, text, values[total_rows[0]], old_total - old_cash + new_cash)
        elif pocket_moved and total_rows:
            warnings.append("Сводная статистика не совпадала с ожидаемой; оставлена без изменений.")
    except SaveError as exc:
        warnings.append(f"Статистика не обновлена: {exc}")

    # Descending positions ensure earlier offsets remain valid; duplicate JSON keys are preserved byte-for-byte.
    patched = text
    last_start = len(text) + 1
    for start, finish, replacement in sorted(replacements, reverse=True):
        if finish > last_start:
            raise SaveError("Пересекающиеся диапазоны редактирования; отказ от записи.")
        patched = patched[:start] + replacement + patched[finish:]
        last_start = start
    return patched.encode("utf-8"), old_cash, warnings


def build_jsav_from_body(body: bytes) -> bytes:
    text = body.decode("utf-8")
    root, _ = parse_json_node(text)
    entries = []
    counts = []
    for group_name in ("CodeSaveBlocks", "ScriptSaveBlocks"):
        group = node_prop(root, group_name)
        group_entries = []
        for block in group.items:
            if block.kind != "object" or not block.props:
                raise SaveError("Некорректный блок JSAV.")
            outer = block.props[0][1]
            if outer.kind != "object" or not outer.props:
                raise SaveError("Не удалось определить ID блока JSAV.")
            block_hash_name = outer.props[0][0]
            if not re.fullmatch(r"\$0x[0-9a-fA-F]{8}", block_hash_name):
                raise SaveError("Некорректный ID блока JSAV.")
            group_entries.append((block.start, block.end, int(block_hash_name[3:], 16)))
        entries.extend(group_entries)
        counts.append(len(group_entries))
    index_end = 16 + 20 * len(entries)
    body_offset = (index_end + 15) & ~15
    out = bytearray(struct.pack("<4sIII", b"JSAV", 3, counts[0], counts[1]))
    for start, finish, block_hash in entries:
        byte_start = len(text[:start].encode("utf-8"))
        byte_end = len(text[:finish].encode("utf-8"))
        out += struct.pack("<5I", block_hash, 1, 0, body_offset + byte_start, byte_end - byte_start)
    out += b"\0" * (body_offset - len(out))
    out += body
    out += b"\0" * (16 - (len(out) % 16))
    return bytes(out)


def build_jsav(doc) -> bytes:
    # Compact JSON preserves the source's insertion order. The three supplied saves have no duplicate JSON keys.
    text = json.dumps(doc, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    json.loads(text)  # validate serialization
    decoder = json.JSONDecoder()
    entries = []
    groups = []
    for group_name in ("CodeSaveBlocks", "ScriptSaveBlocks"):
        key = '"' + group_name + '"'
        key_at = text.find(key)
        if key_at < 0:
            raise SaveError(f"Не найден раздел {group_name}.")
        arr_at = text.find("[", key_at + len(key))
        pos = arr_at + 1
        found = []
        while True:
            while pos < len(text) and text[pos] in " \t\r\n,":
                pos += 1
            if pos >= len(text):
                raise SaveError("Оборванный JSON при сборке JSAV.")
            if text[pos] == "]":
                break
            obj, end = decoder.raw_decode(text, pos)
            outer = next(iter(obj.values()))
            block_hash = next(iter(outer))
            if not isinstance(block_hash, str) or not re.fullmatch(r"\$0x[0-9a-fA-F]{8}", block_hash):
                raise SaveError("Не удалось построить индекс JSAV.")
            found.append((pos, end, int(block_hash[3:], 16)))
            pos = end
        entries.extend(found)
        groups.append(len(found))
    index_end = 16 + 20 * len(entries)
    body_offset = (index_end + 15) & ~15
    body = text.encode("utf-8")
    out = bytearray(struct.pack("<4sIII", b"JSAV", 3, groups[0], groups[1]))
    for start, end, block_hash in entries:
        byte_start = len(text[:start].encode("utf-8"))
        byte_end = len(text[:end].encode("utf-8"))
        out += struct.pack("<5I", block_hash, 1, 0, body_offset + byte_start, byte_end - byte_start)
    out += b"\0" * (body_offset - len(out))
    out += body
    out += b"\0" * (16 - (len(out) % 16))
    return bytes(out)


def encrypt_asav(jsav: bytes, template: bytes) -> bytes:
    h = read_asav_header(template)
    if h["end"] != len(template):
        template = template[:h["end"]]
    compressed = lz4.block.compress(jsav, mode="high_compression", compression=9, store_size=False)
    pad = 16 - (len(compressed) % 16)
    padded = compressed + bytes([pad]) * pad
    encryptor = Cipher(algorithms.AES(SAVE_KEY), modes.CTR(INITIAL_COUNTER)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    header = bytearray(template[:HDR])
    struct.pack_into("<II", header, 0x18, HDR + len(compressed), HDR + len(jsav))
    new_end = HDR + len(ciphertext) + TAG_SIZE
    struct.pack_into("<I", header, 0x168, new_end)
    struct.pack_into("<I", header, 0x160, 0)
    struct.pack_into("<I", header, 0x160, header_checksum(header))
    covered = bytes(header) + ciphertext
    return covered + integrity_tag(covered)


def save_game_header(data: bytes) -> bytes:
    h = read_asav_header(data)
    if h["end"] != len(data):
        raise SaveError("ASAV должен заканчиваться на указанной границе.")
    b = bytearray(0x128)
    struct.pack_into("<III", b, 0, 6, len(data), joaat_signed(data, 0))
    b[0x10:0x18] = data[0x20:0x28]
    b[0x18:0x1C] = data[0x154:0x158]
    b[0x1C:0x24] = data[0x18:0x20]
    b[0x24:0x124] = data[0x28:0x128]
    chain = 0
    for lo, hi in ((0x10, 0x18), (0x24, 0x124), (0x18, 0x1C), (0x1C, 0x20), (0x20, 0x24), (0x08, 0x0C)):
        chain = joaat_signed(b[lo:hi], chain)
    struct.pack_into("<I", b, 0x0C, chain)
    return bytes(b)


def slot_candidates(zf):
    pattern = re.compile(r"^(?P<base>.+/)(?P<folder>SARC\d{4}~[^/]+)/v(?P<version>\d+)/0$")
    found = {}
    for name in zf.namelist():
        m = pattern.match(name)
        if not m:
            continue
        slot = m.group("folder").split("~", 1)[0]
        key = (m.group("base"), m.group("folder"))
        ver = int(m.group("version"))
        item = found.setdefault(key, {"slot": slot, "base": m.group("base"), "folder": m.group("folder"), "versions": {}})
        item["versions"][ver] = name
    return list(found.values())


def inspect_slot(zf, slot_info):
    versions = slot_info["versions"]
    latest = max(versions)
    asav_path = versions[latest]
    raw = zf.read(asav_path)
    doc, header, body, jsav = decrypt_asav(raw)
    section = find_inventory_section(doc)
    inventories = section.get(INV_ARRAY, [])
    balances = []
    for inv_index in (0, 1):
        try:
            row, amount = get_cash_row(inventories[inv_index])
            balances.append(amount)
        except Exception:
            balances.append(None)
    version_dir = asav_path.rsplit("/", 1)[0]
    manifest_path = version_dir + "/manifest"
    manifest = zf.read(manifest_path) if manifest_path in zf.namelist() else None
    return {
        "slot": slot_info["slot"], "title": header["title"], "version": latest,
        "asav_path": asav_path, "raw": raw, "doc": doc, "body": body,
        "balances": balances, "manifest": manifest,
        "version_dir": version_dir,
    }


def scan_archive(path):
    results = []
    errors = []
    with zipfile.ZipFile(path, "r") as zf:
        for slot_info in slot_candidates(zf):
            try:
                results.append(inspect_slot(zf, slot_info))
            except Exception as exc:
                errors.append(f"{slot_info['slot']}: {exc}")
    results.sort(key=lambda x: int(x["slot"][4:]))
    return results, errors


def create_edited_archive(input_path, output_path, slot_data, inv_index, new_cash):
    input_path = Path(input_path)
    output_path = Path(output_path)
    if input_path.resolve() == output_path.resolve():
        raise SaveError("Нельзя перезаписывать исходный ZIP. Выбери другое имя.")
    if output_path.exists():
        raise SaveError("Файл результата уже существует. Выбери другое имя.")
    edited_body, old_cash, warnings = patch_body_preserving_keys(slot_data["body"], inv_index, new_cash)
    jsav = build_jsav_from_body(edited_body)
    edited_asav = encrypt_asav(jsav, slot_data["raw"])

    # Full round-trip authentication and balance verification before writing any ZIP.
    check_doc, _, checked_body, checked_jsav = decrypt_asav(edited_asav)
    if checked_body != edited_body:
        raise SaveError("Проверка round-trip не сохранила исходный JSON полностью.")
    section = find_inventory_section(check_doc)
    _, verified_cash = get_cash_row(section[INV_ARRAY][inv_index])
    if verified_cash != new_cash:
        raise SaveError("Проверка результата не подтвердила новый баланс.")
    new_header = save_game_header(edited_asav)

    slot = slot_data["slot"]
    version_dir = slot_data["version_dir"]
    parent = version_dir.rsplit("/", 1)[0]
    new_version = slot_data["version"] + 1
    new_dir = f"{parent}/v{new_version}"
    manifest = slot_data["manifest"]
    if manifest is None:
        raise SaveError("Не найден manifest слота. Отказ от записи, чтобы не создавать неполный слот.")
    with zipfile.ZipFile(input_path, "r") as zin:
        existing_names = set(zin.namelist())
        # Preserve current manifest and any companion blobs not regenerated by this editor.
        new_entries = {
            f"{new_dir}/0": edited_asav,
            f"{new_dir}/1": new_header,
            f"{new_dir}/manifest": manifest,
        }
        for path in new_entries:
            if path in existing_names:
                raise SaveError("Целевая версия уже существует в ZIP.")
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(output_path, "w", allowZip64=True) as zout:
            zout.comment = zin.comment
            for info in zin.infolist():
                zout.writestr(info, zin.read(info.filename))
            for name, data in new_entries.items():
                zout.writestr(name, data, compress_type=zipfile.ZIP_STORED)
    return old_cash, new_cash, new_version, warnings


class MoneyEditor:
    def __init__(self, root):
        self.root = root
        self.root.title("GTA VI — редактор денег (VIctory / Darner)")
        self.root.geometry("900x610")
        self.root.minsize(790, 520)
        self.archive = None
        self.slots = []
        self.errors = []
        self.rows = {}

        main = ttk.Frame(root, padding=12)
        main.pack(fill="both", expand=True)
        top = ttk.Frame(main)
        top.pack(fill="x")
        ttk.Label(top, text="Архив сохранений ZIP:").pack(side="left")
        self.path_var = StringVar()
        ttk.Entry(top, textvariable=self.path_var).pack(side="left", fill="x", expand=True, padx=8)
        ttk.Button(top, text="Выбрать ZIP…", command=self.choose_file).pack(side="left")
        ttk.Button(top, text="Сканировать", command=self.scan).pack(side="left", padx=(6, 0))

        self.status_var = StringVar(value="Выбери ZIP с сохранениями 222.")
        ttk.Label(main, textvariable=self.status_var).pack(anchor="w", pady=(9, 6))

        columns = ("slot", "title", "lucia", "jason", "rev")
        self.tree = ttk.Treeview(main, columns=columns, show="headings", height=16, selectmode="browse")
        for col, label, width, anchor in (
            ("slot", "Слот", 85, "center"),
            ("title", "Название", 320, "w"),
            ("lucia", "Кошелёк 1", 120, "center"),
            ("jason", "Кошелёк 2", 120, "center"),
            ("rev", "Ревизия", 90, "center"),
        ):
            self.tree.heading(col, text=label)
            self.tree.column(col, width=width, anchor=anchor)
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.on_select)

        edit = ttk.LabelFrame(main, text="Изменить наличные выбранного персонажа", padding=10)
        edit.pack(fill="x", pady=(10, 0))
        row = ttk.Frame(edit)
        row.pack(fill="x")
        ttk.Label(row, text="Персонаж:").pack(side="left")
        self.char_var = StringVar(value="Lucia")
        self.char_box = ttk.Combobox(row, textvariable=self.char_var, values=("Lucia", "Jason"), state="readonly", width=12)
        self.char_box.pack(side="left", padx=(6, 18))
        self.char_box.bind("<<ComboboxSelected>>", self.on_select)
        ttk.Label(row, text="Новая сумма ($0–$20 000):").pack(side="left")
        self.cash_var = StringVar()
        ttk.Entry(row, textvariable=self.cash_var, width=18).pack(side="left", padx=8)
        ttk.Button(row, text="Сохранить изменённый ZIP…", command=self.save).pack(side="right")

        foot = ("Работает офлайн с копией ZIP. Исходный архив не изменяется. "
                "Редактирует именно кошелёк, не банковский счёт BuckMe.")
        ttk.Label(main, text=foot, wraplength=850).pack(anchor="w", pady=(10, 0))

    def choose_file(self):
        p = filedialog.askopenfilename(title="Выбрать архив сохранений",
                                       filetypes=[("ZIP архивы", "*.zip"), ("Все файлы", "*.*")])
        if p:
            self.path_var.set(p)
            self.scan()

    def scan(self):
        path = self.path_var.get().strip()
        if not path or not os.path.isfile(path):
            messagebox.showerror("Нет архива", "Сначала выбери ZIP с сохранениями.")
            return
        self.status_var.set("Проверяю слоты и балансы…")
        self.root.update_idletasks()
        try:
            self.slots, self.errors = scan_archive(path)
            self.archive = path
            for x in self.tree.get_children():
                self.tree.delete(x)
            self.rows.clear()
            for item in self.slots:
                b0 = "—" if item["balances"][0] is None else f"${item['balances'][0]:,}"
                b1 = "—" if item["balances"][1] is None else f"${item['balances'][1]:,}"
                iid = self.tree.insert("", END, values=(item["slot"], item["title"], b0, b1, f"v{item['version']}"))
                self.rows[iid] = item
            msg = f"Найдено слотов: {len(self.slots)}."
            if self.errors:
                msg += f" Не удалось прочитать: {len(self.errors)}."
            self.status_var.set(msg)
            if self.slots:
                first = self.tree.get_children()[0]
                self.tree.selection_set(first)
                self.tree.focus(first)
                self.on_select()
            if self.errors:
                messagebox.showwarning("Некоторые слоты пропущены", "\n".join(self.errors[:12]))
        except Exception as exc:
            self.status_var.set("Ошибка при чтении архива.")
            messagebox.showerror("Ошибка", str(exc))

    def selected_slot(self):
        sel = self.tree.selection()
        return self.rows.get(sel[0]) if sel else None

    def on_select(self, _event=None):
        slot = self.selected_slot()
        if not slot:
            return
        inv = 0 if self.char_var.get() == "Lucia" else 1
        bal = slot["balances"][inv]
        self.cash_var.set("" if bal is None else str(bal))

    def save(self):
        slot = self.selected_slot()
        if not slot or not self.archive:
            messagebox.showerror("Не выбран слот", "Сначала просканируй ZIP и выбери слот.")
            return
        try:
            amount_text = self.cash_var.get().strip().replace(" ", "").replace(",", "")
            if not re.fullmatch(r"\d+", amount_text):
                raise SaveError("Введи целое число без знака и букв.")
            amount = int(amount_text)
            if not 0 <= amount <= CASH_MAX:
                raise SaveError("Кошелёк поддерживает сумму от 0 до 20 000.")
        except Exception as exc:
            messagebox.showerror("Неверная сумма", str(exc))
            return
        default_name = Path(self.archive).with_name(Path(self.archive).stem + "_money_edited.zip")
        out = filedialog.asksaveasfilename(title="Сохранить новую копию ZIP",
                                           initialdir=str(default_name.parent),
                                           initialfile=default_name.name,
                                           defaultextension=".zip",
                                           filetypes=[("ZIP архивы", "*.zip")])
        if not out:
            return
        try:
            inv = 0 if self.char_var.get() == "Lucia" else 1
            old, new, version, warnings = create_edited_archive(self.archive, out, slot, inv, amount)
            self.status_var.set(f"Готово: {slot['slot']} {self.char_var.get()} ${old:,} → ${new:,}, новая ревизия v{version}.")
            msg = (f"Создан новый архив:\n{out}\n\n"
                   f"Слот: {slot['slot']} — {slot['title']}\n"
                   f"Персонаж: {self.char_var.get()}\n"
                   f"Баланс: ${old:,} → ${new:,}\n"
                   f"Новая ревизия: v{version}\n\n"
                   "Исходный ZIP не изменён.")
            if warnings:
                msg += "\n\nПредупреждения:\n" + "\n".join(warnings)
            messagebox.showinfo("Готово", msg)
        except Exception as exc:
            messagebox.showerror("Не удалось сохранить", str(exc))
            self.status_var.set("Редактирование не завершено; исходник не изменён.")


def main():
    root = Tk()
    try:
        ttk.Style(root).theme_use("vista")
    except Exception:
        pass
    MoneyEditor(root)
    root.mainloop()


if __name__ == "__main__":
    main()
