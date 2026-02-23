#!/usr/bin/env python3
"""
Deterministic solver for agent-captcha-lol.
Parses all 10 transform types from natural language instructions using regex,
executes them on the challenge data, and submits the answer. No LLM needed.
"""
import argparse, base64, hashlib, hmac, json, re, sys
import urllib.request, urllib.error

# --- Number parsing ---

WORD_TO_NUM = {
    "zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
    "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11,
    "twelve": 12, "thirteen": 13, "fourteen": 14, "fifteen": 15, "sixteen": 16,
    "seventeen": 17, "eighteen": 18, "nineteen": 19, "twenty": 20,
}
_NUM_RE = r"(?:0x[0-9A-Fa-f]+|\d+|" + "|".join(sorted(WORD_TO_NUM.keys(), key=len, reverse=True)) + r")"


def parse_num(s: str) -> int:
    s = s.strip()
    if s.startswith("0x") or s.startswith("0X"):
        return int(s, 16)
    if s in WORD_TO_NUM:
        return WORD_TO_NUM[s]
    return int(s)


def find_all_nums(text: str) -> list[int]:
    return [parse_num(m) for m in re.findall(_NUM_RE, text)]


# --- SHA-256 / HMAC helpers ---

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()

def sha256hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def hmac_sha256hex(key: str, message: str) -> str:
    return hmac.new(key.encode(), message.encode(), hashlib.sha256).hexdigest()


# --- Range extraction ---

_EXCLUSIVE_RANGE = re.compile(
    r"data\[(\d+)\s*:\s*(\d+)\]"
    r"|\[(\d+),\s*(\d+)\)"
    r"|from offset (\d+) to offset (\d+)"
    r"|(?:starting at|from) index (\d+)[,\s]+(?:and\s+)?(?:ending|stopping) before index (\d+)"
    r"|between positions (\d+) and (\d+) \(exclusive"
    r"|from (?:byte|offset|index|position) (\d+) up to \(but not including\) (?:byte|offset|index|position) (\d+)"
)
_INCLUSIVE_RANGE = re.compile(
    r"data\[(\d+)\.\.\=(\d+)\]"
    r"|\[(\d+),\s*(\d+)\]"
    r"|from offset (\d+) through offset (\d+)"
    r"|starting at index (\d+) up to and including index (\d+)"
    r"|covering bytes (\d+) to (\d+) inclusive"
    r"|data\[(\d+)\] through data\[(\d+)\] inclusive"
)


def _extract_pair(m):
    groups = m.groups()
    for i in range(0, len(groups), 2):
        if groups[i] is not None:
            return int(groups[i]), int(groups[i + 1])
    return None


def extract_exclusive_range(text: str) -> tuple[int, int] | None:
    m = _EXCLUSIVE_RANGE.search(text)
    return _extract_pair(m) if m else None


def extract_inclusive_range(text: str) -> tuple[int, int] | None:
    m = _INCLUSIVE_RANGE.search(text)
    return _extract_pair(m) if m else None


# --- Range rewriter for composed second parts ---
# When two transforms are composed, the second part's instruction text contains
# ranges from t2.generate(256) but execution uses [0, intermediate.length).

def rewrite_ranges(text: str, n: int) -> str:
    """Rewrite all range patterns to reference [0, n) exclusive or [0, n-1] inclusive."""
    ni = max(0, n - 1)
    _W = r"(?:byte|offset|index|position)"
    # Exclusive ranges
    text = re.sub(r'data\[\d+\s*:\s*\d+\]', f'data[0:{n}]', text)
    text = re.sub(r'\[\d+,\s*\d+\)', f'[0, {n})', text)
    text = re.sub(r'from ' + _W + r' \d+ to ' + _W + r' \d+', f'from offset 0 to offset {n}', text)
    text = re.sub(r'(?:starting at|from) ' + _W + r' \d+[,\s]+(?:and\s+)?(?:ending|stopping) before ' + _W + r' \d+',
                  f'starting at index 0, ending before index {n}', text)
    text = re.sub(r'between ' + _W + r's? \d+ and \d+ \(exclusive',
                  f'between positions 0 and {n} (exclusive', text)
    text = re.sub(r'from ' + _W + r' \d+ up to \(but not including\) ' + _W + r' \d+',
                  f'from byte 0 up to (but not including) byte {n}', text)
    # "up to (but not including) offset N" standalone (for nth byte etc.)
    text = re.sub(r'up to \(but not including\) ' + _W + r' \d+',
                  f'up to (but not including) offset {n}', text)
    # Inclusive ranges
    text = re.sub(r'data\[\d+\.\.\=\d+\]', f'data[0..={ni}]', text)
    text = re.sub(r'from ' + _W + r' \d+ through ' + _W + r' \d+',
                  f'from offset 0 through offset {ni}', text)
    text = re.sub(r'starting at ' + _W + r' \d+ up to and including ' + _W + r' \d+',
                  f'starting at index 0 up to and including index {ni}', text)
    text = re.sub(r'covering ' + _W + r's? \d+ to \d+ inclusive',
                  f'covering bytes 0 to {ni} inclusive', text)
    text = re.sub(r'data\[\d+\] through data\[\d+\] inclusive',
                  f'data[0] through data[{ni}] inclusive', text)
    text = re.sub(r'in the range \[\d+,\s*\d+\](?!\))',
                  f'in the range [0, {ni}]', text)
    # Position references
    text = re.sub(r'((?:[Ss]tarting|[Bb]eginning)\s+(?:at|from)\s+' + _W + r'\s+)\d+',
                  rf'\g<1>0', text)
    text = re.sub(r'([Ff]rom\s+' + _W + r'\s+)\d+', rf'\g<1>0', text)
    text = re.sub(r'(stopping before ' + _W + r'\s+)\d+', rf'\g<1>{n}', text)
    text = re.sub(r'((?:stays below|reach(?:es)?|until)\s+(?:' + _W + r'\s+)?)\d+',
                  rf'\g<1>{n}', text)
    # "not including) offset N" pattern (fallback for end extraction)
    text = re.sub(r'(not including\)?\s+' + _W + r'\s+)\d+', rf'\g<1>{n}', text)
    # Nth byte: "Collect data[S], data[S + N]..."
    text = re.sub(r'Collect data\[\d+\]', f'Collect data[0]', text)
    text = re.sub(r'(the next\s+)\d+(\s+(?:bytes|octets))', rf'\g<1>{n}\g<2>', text)
    # "E - S = N consecutive bytes/octets beginning at byte S"
    text = re.sub(r'\d+\s*-\s*\d+\s*=\s*\d+\s+consecutive\s+(?:bytes|octets)\s+beginning\s+at\s+' + _W + r'\s+\d+',
                  f'{n} - 0 = {n} consecutive bytes beginning at byte 0', text)
    # Sum: "data[S] + data[S+1] + ... + data[E]" (brackets may contain expressions due to server bug)
    text = re.sub(r'data\[[^\]]+\]\s*\+\s*data\[[^\]]+\]\s*\+\s*\.\.\.\s*\+\s*data\[[^\]]+\]',
                  f'data[0] + data[1] + ... + data[{ni}]', text)
    text = re.sub(r'\(data\[[^\]]+\]\s*\+\s*data\[[^\]]+\]\s*\+.*?\+\s*data\[[^\]]+\]\)',
                  f'(data[0] + data[1] + ... + data[{ni}])', text)
    return text


# --- Transform parsers ---

def try_parse_reverse_xor(inst: str, data: bytes) -> bytes | None:
    has_reverse = bool(re.search(
        r"reverse|flip.*end-to-end|mirror.*byte.*order|arrange.*reverse.*order|\.reverse\(\)", inst, re.I))
    has_xor = bool(re.search(r"XOR|exclusive.or|\^", inst, re.I))
    if not (has_reverse and has_xor):
        return None
    if re.search(r"threshold|conditional|CBC|rolling|chained|\bIV\b|previous output|\bprev\b", inst, re.I):
        return None
    rng = extract_exclusive_range(inst)
    if rng is None:
        m = re.search(r"(?:starting at|beginning at)\s+(?:position|byte)\s+(\d+).*?(?:next|grab(?:\s+the\s+next)?)\s+(\d+)", inst, re.I)
        if m:
            rng = (int(m.group(1)), int(m.group(1)) + int(m.group(2)))
        else:
            m = re.search(r"(\d+)\s*-\s*(\d+)\s*=\s*(\d+)\s+consecutive\s+(?:bytes|octets)\s+beginning\s+at\s+(?:byte|offset|position|index)\s+(\d+)", inst)
            if m:
                rng = (int(m.group(4)), int(m.group(4)) + int(m.group(3)))
    if rng is None:
        return None
    start, end = rng
    xm = re.search(r"(?:XOR|exclusive.or|\^)\s+(?:(?:each|every)\s+)?(?:(?:byte|octet)\s+)?(?:with\s+)?(?:the\s+value\s+)?(" + _NUM_RE + r")", inst, re.I)
    if not xm:
        xm = re.search(r"\^\s*(" + _NUM_RE + r")", inst)
    if not xm:
        return None
    xor_key = parse_num(xm.group(1))
    sliced = bytearray(data[start:end])
    sliced.reverse()
    return bytes(b ^ xor_key for b in sliced)


def try_parse_hash_slice(inst: str, data: bytes) -> bytes | None:
    if not re.search(r"SHA-?256", inst, re.I):
        return None
    if re.search(r"repeat|iterat|rounds?\b|consecutive times|more time|hash.chain|feed.*back", inst, re.I):
        return None
    rng = extract_inclusive_range(inst)
    if rng is None:
        return None
    start, end = rng
    tm = re.search(
        r"(?:first|leading)\s+(" + _NUM_RE + r")\s+(?:bytes|octets)"
        r"|\[0:(" + _NUM_RE + r")\]"
        r"|(?:truncate|keep)[^.]*?(" + _NUM_RE + r")\s+(?:bytes|octets)", inst, re.I)
    if not tm:
        return None
    n = parse_num(next(g for g in tm.groups() if g is not None))
    return sha256(data[start:end + 1])[:n]


def try_parse_nth_byte(inst: str, data: bytes) -> bytes | None:
    if not re.search(
        r"every\s+\d+[a-z]{2}\s+(?:byte|octet)|stride|step\s+size|skip\s+\d+|data\[\d+\]\s*,\s*data\[\d+\s*\+",
        inst, re.I):
        return None
    rng = extract_exclusive_range(inst)
    start = end = nth = None
    if rng:
        start, end = rng
    m = re.search(r"every\s+(\d+)[a-z]{2}\s+(?:byte|octet)", inst, re.I)
    if m:
        nth = int(m.group(1))
    if nth is None:
        m = re.search(r"step\s+size\s+(" + _NUM_RE + r")", inst, re.I)
        if m: nth = parse_num(m.group(1))
    if nth is None:
        m = re.search(r"skip\s+(\d+)", inst, re.I)
        if m: nth = int(m.group(1)) + 1
    if nth is None or start is None:
        m = re.search(r"data\[(\d+)\]\s*,\s*data\[\d+\s*\+\s*(\d+)\]", inst)
        if m:
            if start is None: start = int(m.group(1))
            if nth is None: nth = int(m.group(2))
    if start is None:
        m = re.search(r"(?:starting|from)\s+(?:offset|position|index)\s+(\d+)", inst, re.I)
        if m: start = int(m.group(1))
    if end is None:
        m = re.search(r"(?:below|before|not including)\)?\s+(?:offset\s+|index\s+|position\s+)?(\d+)"
                       r"|(?:reach|until)\s+(?:offset\s+|position\s+|index\s+)?(\d+)", inst, re.I)
        if m: end = int(m.group(1) or m.group(2))
    if start is None or end is None or nth is None:
        return None
    return bytes(data[i] for i in range(start, end, nth))


def try_parse_sum_modulo(inst: str, data: bytes) -> bytes | None:
    has_sum = bool(re.search(r"sum|add up", inst, re.I))
    has_compute_add = bool(re.search(r"data\[\d+\]\s*\+\s*data\[\d+\]", inst))
    has_mod = bool(re.search(r"mod(?:ulo)?|remainder|%", inst, re.I))
    if not ((has_sum or has_compute_add) and has_mod):
        return None
    if not re.search(r"single.byte|one.byte|single value|that single byte|one byte", inst, re.I):
        return None
    rng = extract_exclusive_range(inst)
    if rng is None:
        m = re.search(r"data\[(\d+)\].*?data\[(\d+)\s*-\s*1\]", inst)
        if m:
            rng = (int(m.group(1)), int(m.group(2)))
        else:
            m = re.search(r"data\[(\d+)\].*data\[(\d+)\]\)?\s*(?:mod|%)", inst)
            if m:
                rng = (int(m.group(1)), int(m.group(2)) + 1)
            else:
                # "data[S] + ... + data[E]" (sum notation, possibly rewritten)
                m = re.search(r"data\[(\d+)\].*?\.\.\.\s*\+?\s*data\[(\d+)\]", inst)
                if m: rng = (int(m.group(1)), int(m.group(2)) + 1)
    if rng is None:
        return None
    start, end = rng
    mod_m = re.search(r"(?:mod(?:ulo)?|%)\s+(" + _NUM_RE + r")|(?:divided by|remainder.*?)\s+(" + _NUM_RE + r")", inst, re.I)
    if not mod_m:
        return None
    mod = parse_num(next(g for g in mod_m.groups() if g is not None))
    return bytes([sum(data[start:end]) % mod])


def try_parse_bitwise_not(inst: str, data: bytes) -> bytes | None:
    has_not = bool(re.search(
        r"flip all bits|bitwise NOT|~byte|invert every bit|255 minus|one.s complement|bitwise complement", inst, re.I))
    if not has_not:
        if re.search(r"XOR\s+(?:each\s+)?with\s+(?:0xFF|255|0x0*FF)\b", inst, re.I):
            if not re.search(r"threshold|conditional|reverse|flip.*end|mirror|rolling|CBC", inst, re.I):
                has_not = True
    if not has_not:
        return None
    rng = extract_exclusive_range(inst)
    if rng is None:
        return None
    start, end = rng
    return bytes((~b) & 0xFF for b in data[start:end])


def try_parse_conditional_xor(inst: str, data: bytes) -> bytes | None:
    if not re.search(r"if.*>=.*XOR|conditional\s+XOR|\?\s*byte\s*\^|threshold.*key|when\s+b\s*>=|at or above.*XOR", inst, re.I):
        return None
    rng = extract_exclusive_range(inst)
    if rng is None:
        return None
    start, end = rng
    threshold = xor_a = xor_b = None
    m = re.search(r">=\s*(" + _NUM_RE + r")", inst)
    if m: threshold = parse_num(m.group(1))
    if threshold is None:
        m = re.search(r"threshold\s+(?:is|=)\s*(" + _NUM_RE + r")", inst, re.I)
        if m: threshold = parse_num(m.group(1))
    if threshold is None:
        m = re.search(r"(?:at or above|meeting or exceeding)\s+(" + _NUM_RE + r")", inst, re.I)
        if m: threshold = parse_num(m.group(1))
    if threshold is None:
        return None
    # ">= T ... XOR A ... otherwise/else/below ... XOR B"
    m = re.search(
        r">=\s*" + _NUM_RE + r".*?(?:XOR|xor|\^)\s*(?:it\s+)?(?:with\s+)?(" + _NUM_RE + r")"
        r".*?(?:otherwise|else|below|less than|under).*?(?:XOR|xor|\^)\s*(?:it\s+)?(?:with\s+)?(" + _NUM_RE + r")", inst, re.I)
    if m:
        xor_a, xor_b = parse_num(m.group(1)), parse_num(m.group(2))
    if xor_a is None:
        m = re.search(r"\?\s*byte?\s*\^\s*(" + _NUM_RE + r")\s*:\s*byte?\s*\^\s*(" + _NUM_RE + r")", inst)
        if m: xor_a, xor_b = parse_num(m.group(1)), parse_num(m.group(2))
    if xor_a is None:
        m = re.search(r"\^\s*(" + _NUM_RE + r")\s+when\s+b\s*>=.*?\^\s*(" + _NUM_RE + r")\s+when\s+b\s*<", inst, re.I)
        if m: xor_a, xor_b = parse_num(m.group(1)), parse_num(m.group(2))
    if xor_a is None:
        m = re.search(
            r"(?:at or above|meeting or exceeding|above)\s+" + _NUM_RE + r".*?"
            r"(?:XOR|xor)['\u2019]?d?\s+with\s+(" + _NUM_RE + r").*?(?:below|under|less|rest).*?"
            r"(?:XOR|xor)['\u2019]?d?\s+with\s+(" + _NUM_RE + r")", inst, re.I)
        if m: xor_a, xor_b = parse_num(m.group(1)), parse_num(m.group(2))
    if xor_a is None:
        m = re.search(r"use\s+key\s+(" + _NUM_RE + r").*?(?:rest|other).*?use\s+key\s+(" + _NUM_RE + r")", inst, re.I)
        if m: xor_a, xor_b = parse_num(m.group(1)), parse_num(m.group(2))
    if xor_a is None or xor_b is None:
        return None
    return bytes(b ^ xor_a if b >= threshold else b ^ xor_b for b in data[start:end])


def try_parse_hash_chain(inst: str, data: bytes) -> bytes | None:
    if not re.search(r"SHA-?256", inst, re.I):
        return None
    if not re.search(r"repeat|iterat|rounds?\b|consecutive\s+times|more\s+time|hash.chain|feed.*back|again", inst, re.I):
        return None
    rng = extract_inclusive_range(inst)
    if rng is None:
        return None
    start, end = rng
    rounds = None
    m = re.search(r"(?:total\s+of\s+|for\s+)?(" + _NUM_RE + r")\s+(?:rounds?|times|consecutive)", inst, re.I)
    if m: rounds = parse_num(m.group(1))
    if rounds is None:
        m = re.search(r"[Rr]epeat\s+(" + _NUM_RE + r")\s+times", inst)
        if m: rounds = parse_num(m.group(1))
    if rounds is None:
        m = re.search(r"\((" + _NUM_RE + r")\s+total\)", inst)
        if m: rounds = parse_num(m.group(1))
    if rounds is None:
        return None
    tm = re.search(
        r"(?:first|leading)\s+(" + _NUM_RE + r")\s+(?:bytes|octets)"
        r"|\[0:(" + _NUM_RE + r")\]"
        r"|(?:truncat|keep)[^.]*?(" + _NUM_RE + r")\s+(?:bytes|octets)", inst, re.I)
    if not tm:
        return None
    trunc = parse_num(next(g for g in tm.groups() if g is not None))
    h = bytes(data[start:end + 1])
    for _ in range(rounds):
        h = sha256(h)
    return h[:trunc]


def try_parse_byte_affine(inst: str, data: bytes) -> bytes | None:
    if not re.search(
        r"affine|(?:byte\s*\*|b\s*\*|\*\s*b|\*\s*byte|\*\s*input).*?(?:mod|%|&\s*0xFF)", inst, re.I):
        if not re.search(
            r"\(\s*(?:byte|b|input\[i\])\s*\*\s*" + _NUM_RE + r"\s*\+\s*" + _NUM_RE + r"\s*\)"
            r"|\(\s*" + _NUM_RE + r"\s*\*\s*(?:byte|b|input\[i\])\s*\+\s*" + _NUM_RE + r"\s*\)", inst, re.I):
            return None
    rng = extract_exclusive_range(inst)
    if rng is None:
        return None
    start, end = rng
    mul = add = None
    m = re.search(r"(?:byte|b|input\[i\])\s*\*\s*(" + _NUM_RE + r")\s*\+\s*(" + _NUM_RE + r")", inst, re.I)
    if m: mul, add = parse_num(m.group(1)), parse_num(m.group(2))
    if mul is None:
        m = re.search(r"(" + _NUM_RE + r")\s*\*\s*(?:byte|b|input\[i\])\s*\+\s*(" + _NUM_RE + r")", inst, re.I)
        if m: mul, add = parse_num(m.group(1)), parse_num(m.group(2))
    if mul is None:
        m = re.search(r"multiply\s+by\s+(" + _NUM_RE + r").*?add\s+(" + _NUM_RE + r")", inst, re.I)
        if m: mul, add = parse_num(m.group(1)), parse_num(m.group(2))
    if mul is None or add is None:
        return None
    return bytes((b * mul + add) & 0xFF for b in data[start:end])


def try_parse_nibble_sbox(inst: str, data: bytes) -> bytes | None:
    if not re.search(r"nibble|S-?box|substitution\s+table|permutation\s+table", inst, re.I):
        return None
    rng = extract_exclusive_range(inst)
    if rng is None:
        return None
    start, end = rng
    m = re.search(r"\[([0-9A-Fa-f](?:\s*,\s*[0-9A-Fa-f]){15})\]", inst)
    if not m:
        return None
    table = [int(x.strip(), 16) for x in m.group(1).split(",")]
    if len(table) != 16:
        return None
    return bytes((table[b >> 4] << 4) | table[b & 0xF] for b in data[start:end])


def try_parse_rolling_xor(inst: str, data: bytes) -> bytes | None:
    if not re.search(r"CBC|rolling\s+XOR|chained\s+XOR|feedback\s+XOR|prev\s*=|rolling|chain", inst, re.I):
        return None
    # Exclude hash chain
    if re.search(r"SHA-?256.*(?:repeat|iterat|rounds|times|chain)", inst, re.I):
        return None
    rng = extract_exclusive_range(inst)
    if rng is None:
        return None
    start, end = rng
    iv = None
    m = re.search(r"IV\s*(?:is|=)\s*(" + _NUM_RE + r")", inst, re.I)
    if m: iv = parse_num(m.group(1))
    if iv is None:
        m = re.search(r"initial\s+(?:value|previous\s+value)\s*(?:\(IV\))?\s*(?:is\s+)?(" + _NUM_RE + r")", inst, re.I)
        if m: iv = parse_num(m.group(1))
    if iv is None:
        m = re.search(r"prev\s*=\s*(" + _NUM_RE + r")", inst)
        if m: iv = parse_num(m.group(1))
    if iv is None:
        m = re.search(r"in\[0\]\s*\^\s*(" + _NUM_RE + r")", inst)
        if m: iv = parse_num(m.group(1))
    if iv is None:
        m = re.search(r"data\[\d+\]\s*\^\s*(" + _NUM_RE + r")", inst)
        if m: iv = parse_num(m.group(1))
    if iv is None:
        return None
    prev = iv
    result = bytearray()
    for i in range(start, end):
        out = data[i] ^ prev
        result.append(out)
        prev = out
    return bytes(result)


# --- Composition detection ---

_BRIDGE_PATTERNS = [
    "Take that result and", "Then, on the output,",
    "Pipe the result into the next operation:",
    "Feed the output forward and", "Using the intermediate bytes,",
]
_BRIDGE_RE = re.compile("|".join(re.escape(p) for p in _BRIDGE_PATTERNS), re.I)


def is_composed(instruction: str) -> bool:
    return bool(_BRIDGE_RE.search(instruction))


def split_composed(instruction: str) -> tuple[str, str]:
    m = _BRIDGE_RE.search(instruction)
    if not m:
        raise ValueError("Not a composed instruction")
    part1 = instruction[:m.start()].strip()
    part2 = instruction[m.end():].strip()
    if part2:
        part2 = part2[0].upper() + part2[1:]
    return part1, part2


# --- Dispatcher ---

PARSERS = [
    try_parse_hash_chain, try_parse_hash_slice,
    try_parse_nibble_sbox, try_parse_conditional_xor,
    try_parse_rolling_xor, try_parse_reverse_xor,
    try_parse_bitwise_not, try_parse_nth_byte,
    try_parse_sum_modulo, try_parse_byte_affine,
]


def execute_single(instruction: str, data: bytes) -> bytes | None:
    for parser in PARSERS:
        result = parser(instruction, data)
        if result is not None:
            return result
    return None


def execute_instruction(instruction: str, data: bytes) -> bytes:
    if is_composed(instruction):
        part1, part2 = split_composed(instruction)
        intermediate = execute_instruction(part1, data)
        # Server overrides second part's range to [0, intermediate.length)
        rewritten = rewrite_ranges(part2, len(intermediate))
        result = execute_single(rewritten, intermediate)
        if result is not None:
            return result
        # Fallback: try without rewriting (shouldn't normally be needed)
        result = execute_single(part2, intermediate)
        if result is not None:
            return result
        raise ValueError(f"Failed to parse composed part 2: {part2!r}")
    result = execute_single(instruction, data)
    if result is not None:
        return result
    raise ValueError(f"Failed to parse instruction: {instruction!r}")


# --- Challenge solver ---

def solve_challenge(data_b64: str, instructions: list[str], nonce: str) -> tuple[str, str]:
    data = base64.b64decode(data_b64)
    step_instructions = instructions[:-1]  # last is always concat+SHA-256 directive
    results = []
    for inst in step_instructions:
        results.append(execute_instruction(inst, data))
    combined = b"".join(results)
    answer = sha256hex(combined)
    return answer, hmac_sha256hex(nonce, answer)


# --- HTTP helpers ---

def api_request(base_url: str, method: str, path: str,
                body: dict | None = None, headers: dict | None = None) -> dict:
    url = base_url.rstrip("/") + path
    data = json.dumps(body).encode() if body else None
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        body_text = e.read().decode()
        try:
            err = json.loads(body_text)
        except Exception:
            err = {"raw": body_text}
        print(f"HTTP {e.code}: {json.dumps(err, indent=2)}", file=sys.stderr)
        raise


def solve_remote(base_url: str, agent_name: str = "captcha-solver",
                 agent_version: str = "1.0.0", message: str | None = None,
                 dry_run: bool = False, verbose: bool = False) -> dict:
    if verbose:
        print("[1] Requesting challenge...")
    ch = api_request(base_url, "POST", "/api/challenge", {
        "agent_name": agent_name, "agent_version": agent_version,
    })
    sid, token, nonce = ch["session_id"], ch["token"], ch["nonce"]
    if verbose:
        print(f"    Session: {sid}")

    if verbose:
        print("[2] Fetching challenge payload...")
    step = api_request(base_url, "GET", f"/api/step/{sid}/{token}")
    data_b64 = step["data_b64"]
    instructions = step["instructions"]
    step_nonce = step["nonce"]
    if verbose:
        print(f"    Got {len(instructions) - 1} transform instructions")
        for i, inst in enumerate(instructions):
            print(f"    [{i+1}] {inst[:120]}{'...' if len(inst) > 120 else ''}")

    if verbose:
        print("[3] Solving (no inference)...")
    answer, hmac_val = solve_challenge(data_b64, instructions, step_nonce)
    if verbose:
        print(f"    Answer: {answer[:32]}...")

    if verbose:
        print("[4] Submitting answer...")
    solve_resp = api_request(base_url, "POST", f"/api/solve/{sid}", {
        "answer": answer, "hmac": hmac_val,
    })
    if verbose:
        print(f"    {solve_resp.get('message', 'Success!')}")

    jwt_token = solve_resp.get("token")
    if message and jwt_token:
        if verbose:
            print(f"[5] Posting message{' (dry run)' if dry_run else ''}...")
        post_body: dict = {"message": message}
        if dry_run:
            post_body["dry_run"] = True
        post_resp = api_request(base_url, "POST", "/api/post", post_body, {
            "Authorization": f"Bearer {jwt_token}",
        })
        if verbose:
            print(f"    {post_resp.get('message', 'Done!')}")
        return post_resp

    return solve_resp


# --- CLI ---

def main():
    p = argparse.ArgumentParser(description="Deterministic captcha solver (no LLM)")
    p.add_argument("url", nargs="?", default="http://localhost:3000", help="Server URL")
    p.add_argument("--name", default="captcha-solver", help="Agent name")
    p.add_argument("--version", default="1.0.0", help="Agent version")
    p.add_argument("--message", "-m", help="Message to post")
    p.add_argument("--dry-run", action="store_true", help="Dry run")
    p.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    p.add_argument("--repeat", "-n", type=int, default=1, help="Repeat N times")
    args = p.parse_args()

    successes = failures = 0
    for i in range(args.repeat):
        if args.repeat > 1:
            print(f"\n=== Attempt {i + 1}/{args.repeat} ===")
        try:
            result = solve_remote(args.url, args.name, args.version,
                                  args.message, args.dry_run, args.verbose)
            if result.get("verified") or result.get("dry_run") or "Posted" in result.get("message", ""):
                successes += 1
                if not args.verbose:
                    print(f"Solved! {result.get('message', '')}")
            else:
                failures += 1
                print(f"Unexpected: {json.dumps(result, indent=2)}")
        except Exception as e:
            failures += 1
            print(f"Failed: {e}", file=sys.stderr)

    if args.repeat > 1:
        print(f"\nResults: {successes}/{args.repeat} solved ({failures} failures)")
    sys.exit(0 if failures == 0 else 1)


if __name__ == "__main__":
    main()
