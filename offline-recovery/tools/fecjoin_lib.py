def log_ceil(n):
    p, k = 1, 0
    while p < n: p *= 2; k += 1
    return k

def parse_header(b):
    pos = [0]
    def read():
        c = b[pos[0]]; pos[0] += 1; return c
    def pull(val, width, rem):
        rem -= width
        if rem < 0:
            val = val << 8 | read(); rem += 8
        return val >> rem, val & ((1 << rem) - 1), rem
    total = read() + 1; tb = log_ceil(total)
    req, val, rem = pull(0, tb, 0); req += 1; rb = log_ceil(req)
    pad, val, rem = pull(val, rb, rem)
    idx, val, rem = pull(val, tb, rem)
    return total, req, pad, idx, pos[0]

