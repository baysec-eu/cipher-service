// Brainfuck and Ook! interpreters. Sandboxed: fixed tape, bounded steps, no
// access to the host. These never eval host code; they only step the esolang's
// own 8 instructions. Verified: the canonical Hello World program outputs
// "Hello World!\n".

const MAX_STEPS = 5_000_000;
const TAPE_SIZE = 30000;

// Interpret a Brainfuck program. `stdin` supplies bytes for the ',' command.
export function brainfuckDecode(code, stdin) {
  const program = String(code || '').replace(/[^\[\]<>+\-.,]/g, '');
  const input = new TextEncoder().encode(String(stdin || ''));

  // Precompute bracket matches.
  const jump = new Array(program.length);
  const stack = [];
  for (let i = 0; i < program.length; i++) {
    if (program[i] === '[') stack.push(i);
    else if (program[i] === ']') {
      if (!stack.length) throw new Error(`Unmatched ']' at position ${i}`);
      const open = stack.pop();
      jump[open] = i; jump[i] = open;
    }
  }
  if (stack.length) throw new Error(`Unmatched '[' at position ${stack[stack.length - 1]}`);

  const tape = new Uint8Array(TAPE_SIZE);
  let ptr = 0, pc = 0, inPtr = 0, steps = 0;
  const out = [];

  while (pc < program.length) {
    if (++steps > MAX_STEPS) throw new Error(`Brainfuck step limit (${MAX_STEPS}) exceeded - program may not halt`);
    switch (program[pc]) {
      case '>': ptr = (ptr + 1) % TAPE_SIZE; break;
      case '<': ptr = (ptr - 1 + TAPE_SIZE) % TAPE_SIZE; break;
      case '+': tape[ptr] = (tape[ptr] + 1) & 0xFF; break;
      case '-': tape[ptr] = (tape[ptr] - 1 + 256) & 0xFF; break;
      case '.': out.push(tape[ptr]); break;
      case ',': tape[ptr] = inPtr < input.length ? input[inPtr++] : 0; break;
      case '[': if (tape[ptr] === 0) pc = jump[pc]; break;
      case ']': if (tape[ptr] !== 0) pc = jump[pc]; break;
    }
    pc++;
  }
  return new TextDecoder().decode(Uint8Array.from(out));
}

// Text -> Brainfuck program that prints exactly that text. Deterministic.
// Uses cell 0 as the print cell (carries its value between characters) and
// cell 1 as a scratch multiplication counter. Small deltas use direct +/-;
// large deltas use a multiplication loop a*b plus a short correction. The
// counter cell is always left at 0, so cell 0 stays the only stateful cell.
export function brainfuckEncode(input) {
  const bytes = new TextEncoder().encode(String(input ?? ''));
  let cur = 0;
  let out = '';
  for (const target of bytes) {
    // signed delta in (-128, 128]
    let diff = (target - cur) % 256;
    if (diff > 128) diff -= 256;
    if (diff < -128) diff += 256;
    const abs = Math.abs(diff);
    const sign = diff < 0 ? -1 : 1;
    if (abs <= 10) {
      out += (diff > 0 ? '+'.repeat(diff) : '-'.repeat(-diff));
    } else {
      // Find a*b closest to abs, a in 2..15.
      let bestA = 1, bestB = abs, bestErr = Infinity;
      for (let a = 2; a <= 15; a++) {
        const b = Math.round(abs / a);
        if (b < 1) continue;
        const err = Math.abs(a * b - abs);
        if (err < bestErr) { bestErr = err; bestA = a; bestB = b; }
      }
      const prod = bestA * bestB;
      const op = sign > 0 ? '+' : '-';
      // cell1 = b; loop: cell0 += sign*a, b times; cell1 ends at 0.
      out += '>' + '+'.repeat(bestB) + '[<' + op.repeat(bestA) + '>-]<';
      // correction so cell0 lands exactly on target
      const correction = diff - sign * prod;
      out += (correction > 0 ? '+'.repeat(correction) : '-'.repeat(-correction));
    }
    out += '.';
    cur = target;
  }
  return out;
}

// Ook! -> Brainfuck token remap, then interpret.
const OOK_MAP = {
  'Ook. Ook?': '>', 'Ook? Ook.': '<', 'Ook. Ook.': '+', 'Ook! Ook!': '-',
  'Ook! Ook.': '.', 'Ook. Ook!': ',', 'Ook! Ook?': '[', 'Ook? Ook!': ']'
};

export function ookDecode(code, stdin) {
  // Extract the Ook tokens in order.
  const tokens = (String(code || '').match(/Ook[.?!]/g) || []);
  if (tokens.length % 2 !== 0) throw new Error('Ook! program has an odd number of tokens');
  let bf = '';
  for (let i = 0; i < tokens.length; i += 2) {
    const pair = tokens[i] + ' ' + tokens[i + 1];
    const op = OOK_MAP[pair];
    if (op === undefined) throw new Error(`Invalid Ook! pair: ${pair}`);
    bf += op;
  }
  return brainfuckDecode(bf, stdin);
}

// Text -> Ook!: build the Brainfuck program then remap each command to its
// Ook! token pair. Round-trips via ookDecode.
const BF_TO_OOK = {
  '>': 'Ook. Ook?', '<': 'Ook? Ook.', '+': 'Ook. Ook.', '-': 'Ook! Ook!',
  '.': 'Ook! Ook.', ',': 'Ook. Ook!', '[': 'Ook! Ook?', ']': 'Ook? Ook!'
};

export function ookEncode(input) {
  const bf = brainfuckEncode(input);
  const toks = [];
  for (const ch of bf) if (BF_TO_OOK[ch]) toks.push(BF_TO_OOK[ch]);
  return toks.join(' ');
}
