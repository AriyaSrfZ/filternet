_ECC_L_SPECS = {
    1: (26, 7, 1, 19, 0, 0),
    2: (44, 10, 1, 34, 0, 0),
    3: (70, 15, 1, 55, 0, 0),
    4: (100, 20, 1, 80, 0, 0),
    5: (134, 26, 1, 108, 0, 0),
    6: (172, 18, 2, 68, 0, 0),
    7: (196, 20, 2, 78, 0, 0),
    8: (242, 24, 2, 97, 0, 0),
    9: (292, 30, 2, 116, 0, 0),
    10: (346, 18, 2, 68, 2, 69),
    11: (404, 20, 4, 81, 0, 0),
    12: (466, 24, 2, 92, 2, 93),
    13: (532, 26, 4, 107, 0, 0),
    14: (581, 30, 3, 115, 1, 116),
    15: (655, 22, 5, 87, 1, 88),
    16: (733, 24, 5, 98, 1, 99),
    17: (815, 28, 1, 107, 5, 108),
    18: (901, 30, 5, 120, 1, 121),
    19: (991, 28, 3, 113, 4, 114),
    20: (1085, 28, 3, 107, 5, 108),
}

_ALIGN_POSITIONS = {
    1: (),
    2: (6, 18),
    3: (6, 22),
    4: (6, 26),
    5: (6, 30),
    6: (6, 34),
    7: (6, 22, 38),
    8: (6, 24, 42),
    9: (6, 26, 46),
    10: (6, 28, 50),
    11: (6, 30, 54),
    12: (6, 32, 58),
    13: (6, 34, 62),
    14: (6, 26, 46, 66),
    15: (6, 26, 48, 70),
    16: (6, 26, 50, 74),
    17: (6, 30, 54, 78),
    18: (6, 30, 56, 82),
    19: (6, 30, 58, 86),
    20: (6, 34, 62, 90),
}


def _gf_tables():
    exp = [0] * 512
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    return exp, log


_GF_EXP, _GF_LOG = _gf_tables()


def _gf_mul(a, b):
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_gen_poly(degree):
    poly = [1]
    for i in range(degree):
        factor = [1, _GF_EXP[i]]
        nxt = [0] * (len(poly) + 1)
        for j, a in enumerate(poly):
            for k, b in enumerate(factor):
                nxt[j + k] ^= _gf_mul(a, b)
        poly = nxt
    return poly


def _rs_encode(data, ec_count):
    gen = _rs_gen_poly(ec_count)
    res = list(data) + [0] * ec_count
    for i in range(len(data)):
        coef = res[i]
        if coef != 0:
            for j in range(1, len(gen)):
                res[i + j] ^= _gf_mul(gen[j], coef)
    return res[len(data) :]


def _select_version(byte_len):
    for ver in range(1, 21):
        _, _, g1_b, g1_d, g2_b, g2_d = _ECC_L_SPECS[ver]
        cap_bytes = g1_b * g1_d + g2_b * g2_d
        header_bits = 4 + (8 if ver <= 9 else 16)
        if header_bits + 8 * byte_len <= 8 * cap_bytes:
            return ver
    raise ValueError(f"Payload too long for QR V1-V20 ECC-L ({byte_len} bytes)")


def _encode_codewords(payload_bytes, ver):
    _, ec_len, g1_b, g1_d, g2_b, g2_d = _ECC_L_SPECS[ver]
    cap_bytes = g1_b * g1_d + g2_b * g2_d
    bits = [0, 1, 0, 0]
    count_bits = 8 if ver <= 9 else 16
    n = len(payload_bytes)
    for s in range(count_bits - 1, -1, -1):
        bits.append((n >> s) & 1)
    for b in payload_bytes:
        for s in range(7, -1, -1):
            bits.append((b >> s) & 1)
    max_bits = cap_bytes * 8
    term = min(4, max_bits - len(bits))
    bits.extend([0] * term)
    while len(bits) % 8 != 0:
        bits.append(0)
    data_cw = []
    for i in range(0, len(bits), 8):
        val = 0
        for b in bits[i : i + 8]:
            val = (val << 1) | b
        data_cw.append(val)
    pads = (0xEC, 0x11)
    idx = 0
    while len(data_cw) < cap_bytes:
        data_cw.append(pads[idx % 2])
        idx += 1
    data_blocks = []
    ec_blocks = []
    pos = 0
    for _ in range(g1_b):
        blk = data_cw[pos : pos + g1_d]
        pos += g1_d
        data_blocks.append(blk)
        ec_blocks.append(_rs_encode(blk, ec_len))
    for _ in range(g2_b):
        blk = data_cw[pos : pos + g2_d]
        pos += g2_d
        data_blocks.append(blk)
        ec_blocks.append(_rs_encode(blk, ec_len))
    out = []
    max_d = max(len(b) for b in data_blocks)
    for i in range(max_d):
        for blk in data_blocks:
            if i < len(blk):
                out.append(blk[i])
    for i in range(ec_len):
        for blk in ec_blocks:
            out.append(blk[i])
    rem_bits = 0 if ver == 1 else (7 if ver in (2, 3, 4, 5, 6) else (0 if ver in (7, 8, 9, 10, 11, 12, 13) else 3))
    out_bits = []
    for cw in out:
        for s in range(7, -1, -1):
            out_bits.append((cw >> s) & 1)
    out_bits.extend([0] * rem_bits)
    return out_bits


def _format_bits(mask_id):
    data = (0b01 << 3) | (mask_id & 7)
    d = data << 10
    gen = 0x537
    for i in range(14, 9, -1):
        if (d >> i) & 1:
            d ^= gen << (i - 10)
    raw = ((data << 10) | d) ^ 0x5412
    return [(raw >> i) & 1 for i in range(14, -1, -1)]


def _version_bits(ver):
    d = ver << 12
    gen = 0x1F25
    for i in range(17, 11, -1):
        if (d >> i) & 1:
            d ^= gen << (i - 12)
    raw = (ver << 12) | d
    return [(raw >> i) & 1 for i in range(17, -1, -1)]


def _place_base_patterns(ver):
    size = 17 + 4 * ver
    grid = [[None] * size for _ in range(size)]
    reserved = [[False] * size for _ in range(size)]

    def set_mod(r, c, val):
        if 0 <= r < size and 0 <= c < size:
            grid[r][c] = val
            reserved[r][c] = True

    def place_finder(r0, c0):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = r0 + dr, c0 + dc
                if not (0 <= r < size and 0 <= c < size):
                    continue
                if dr in (-1, 7) or dc in (-1, 7):
                    set_mod(r, c, 0)
                elif dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4):
                    set_mod(r, c, 1)
                else:
                    set_mod(r, c, 0)

    place_finder(0, 0)
    place_finder(0, size - 7)
    place_finder(size - 7, 0)

    pos_list = _ALIGN_POSITIONS[ver]
    for r0 in pos_list:
        for c0 in pos_list:
            if reserved[r0][c0]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    val = 1 if (abs(dr) == 2 or abs(dc) == 2 or (dr == 0 and dc == 0)) else 0
                    set_mod(r0 + dr, c0 + dc, val)

    for i in range(8, size - 8):
        v = 1 if i % 2 == 0 else 0
        if not reserved[6][i]:
            set_mod(6, i, v)
        if not reserved[i][6]:
            set_mod(i, 6, v)

    set_mod(4 * ver + 9, 8, 1)

    for i in range(9):
        if not reserved[8][i]:
            reserved[8][i] = True
            grid[8][i] = 0
        if not reserved[i][8]:
            reserved[i][8] = True
            grid[i][8] = 0
    for i in range(8):
        reserved[8][size - 1 - i] = True
        grid[8][size - 1 - i] = 0
    for i in range(7):
        reserved[size - 1 - i][8] = True
        grid[size - 1 - i][8] = 0

    if ver >= 7:
        vbits = _version_bits(ver)
        for i in range(6):
            for j in range(3):
                b = vbits[17 - (i * 3 + j)]
                set_mod(i, size - 11 + j, b)
                set_mod(size - 11 + j, i, b)

    return grid, reserved


def _apply_data_and_mask(grid, reserved, out_bits, mask_id):
    size = len(grid)
    m = [row[:] for row in grid]
    fns = (
        lambda r, c: (r + c) % 2 == 0,
        lambda r, c: r % 2 == 0,
        lambda r, c: c % 3 == 0,
        lambda r, c: (r + c) % 3 == 0,
        lambda r, c: ((r // 2) + (c // 3)) % 2 == 0,
        lambda r, c: ((r * c) % 2) + ((r * c) % 3) == 0,
        lambda r, c: (((r * c) % 2) + ((r * c) % 3)) % 2 == 0,
        lambda r, c: (((r + c) % 2) + ((r * c) % 3)) % 2 == 0,
    )
    fn = fns[mask_id]
    bi = 0
    up = True
    c = size - 1
    while c > 0:
        if c == 6:
            c -= 1
        rows = range(size - 1, -1, -1) if up else range(size)
        for r in rows:
            for col in (c, c - 1):
                if not reserved[r][col]:
                    bit = out_bits[bi] if bi < len(out_bits) else 0
                    bi += 1
                    m[r][col] = bit ^ (1 if fn(r, col) else 0)
        up = not up
        c -= 2
    fbits = _format_bits(mask_id)
    for i in range(6):
        m[8][i] = fbits[i]
    m[8][7] = fbits[6]
    m[8][8] = fbits[7]
    m[7][8] = fbits[8]
    for i in range(6):
        m[5 - i][8] = fbits[9 + i]
    for i in range(7):
        m[size - 1 - i][8] = fbits[i]
    for i in range(8):
        m[8][size - 8 + i] = fbits[7 + i]
    return m


def _penalty_score(m):
    n = len(m)
    score = 0
    for r in range(n):
        run = 1
        for c in range(1, n):
            if m[r][c] == m[r][c - 1]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)
    for c in range(n):
        run = 1
        for r in range(1, n):
            if m[r][c] == m[r - 1][c]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)
    for r in range(n - 1):
        for c in range(n - 1):
            v = m[r][c]
            if m[r][c + 1] == v and m[r + 1][c] == v and m[r + 1][c + 1] == v:
                score += 3
    p1 = (1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0)
    p2 = (0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1)
    for r in range(n):
        row = tuple(m[r])
        for c in range(n - 10):
            seg = row[c : c + 11]
            if seg == p1 or seg == p2:
                score += 40
    for c in range(n):
        col = tuple(m[r][c] for r in range(n))
        for r in range(n - 10):
            seg = col[r : r + 11]
            if seg == p1 or seg == p2:
                score += 40
    dark = sum(sum(row) for row in m)
    pct = (dark * 100.0) / (n * n)
    score += int(abs(pct - 50.0) // 5.0) * 10
    return score


def encode_qr_matrix(text):
    payload = text.encode("utf-8") if isinstance(text, str) else bytes(text)
    ver = _select_version(len(payload))
    out_bits = _encode_codewords(payload, ver)
    grid, reserved = _place_base_patterns(ver)
    best_m = None
    best_s = 10**9
    for mask_id in range(8):
        cand = _apply_data_and_mask(grid, reserved, out_bits, mask_id)
        sc = _penalty_score(cand)
        if sc < best_s:
            best_s = sc
            best_m = cand
    return best_m


def render_qr_ascii(text, quiet=2, compact=True, invert=True, ansi=False):
    m = text if isinstance(text, list) else encode_qr_matrix(text)
    n = len(m)
    total = n + 2 * quiet
    full = [[0] * total for _ in range(total)]
    for r in range(n):
        for c in range(n):
            full[r + quiet][c + quiet] = m[r][c]
    lines = []
    if ansi:
        for r in range(0, total, 2 if compact else 1):
            row_chars = []
            for c in range(total):
                top = full[r][c]
                bot = full[r + 1][c] if (compact and r + 1 < total) else 0
                if not compact:
                    row_chars.append("\u2588\u2588" if top == 1 else "  ")
                elif top == 1 and bot == 1:
                    row_chars.append("\u2588")
                elif top == 0 and bot == 0:
                    row_chars.append(" ")
                elif top == 1 and bot == 0:
                    row_chars.append("\u2580")
                else:
                    row_chars.append("\u2584")
            lines.append("\x1b[47;30m" + "".join(row_chars) + "\x1b[0m")
        return "\n".join(lines)
    for r in range(0, total, 2 if compact else 1):
        row_chars = []
        for c in range(total):
            t = full[r][c]
            b = full[r + 1][c] if (compact and r + 1 < total) else 0
            if invert:
                t ^= 1
                b ^= 1
            if not compact:
                row_chars.append("\u2588\u2588" if t else "  ")
            elif t and b:
                row_chars.append("\u2588")
            elif t and not b:
                row_chars.append("\u2580")
            elif not t and b:
                row_chars.append("\u2584")
            else:
                row_chars.append(" ")
        lines.append("".join(row_chars))
    return "\n".join(lines)
