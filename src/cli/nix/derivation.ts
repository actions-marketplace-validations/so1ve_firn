export interface DerivationOutputSpec {
  name: string;
  path: string;
  hashAlgo: string;
  hash: string;
}

export interface ParsedDerivationHeader {
  outputs: DerivationOutputSpec[];
  hasInputDrvs: boolean;
  inputSrcs: string[];
}

export function parseDerivationHeader(raw: string): ParsedDerivationHeader {
  let pos = 0;

  function skipWhitespace(): void {
    while (
      pos < raw.length &&
      (raw[pos] === " " ||
        raw[pos] === "\t" ||
        raw[pos] === "\n" ||
        raw[pos] === "\r")
    ) {
      pos += 1;
    }
  }

  function expect(ch: string): void {
    skipWhitespace();
    if (raw[pos] !== ch) {
      throw new Error(`expected '${ch}' at offset ${pos} in derivation header`);
    }
    pos += 1;
  }

  function readString(): string {
    expect('"');
    let out = "";
    let chunkStart = pos;
    while (pos < raw.length) {
      const ch = raw[pos];
      if (ch === '"') {
        out += raw.slice(chunkStart, pos);
        pos += 1;

        return out;
      }
      if (ch === "\\") {
        out += raw.slice(chunkStart, pos);
        pos += 1;
        if (pos >= raw.length) {
          throw new Error("unterminated escape sequence in derivation string");
        }
        const esc = raw[pos];
        if (esc === "n") {
          out += "\n";
        } else if (esc === "r") {
          out += "\r";
        } else if (esc === "t") {
          out += "\t";
        } else {
          out += esc;
        }
        pos += 1;
        chunkStart = pos;

        continue;
      }
      pos += 1;
    }

    throw new Error("unterminated string in derivation header");
  }

  function readList<T>(readItem: () => T): T[] {
    expect("[");
    skipWhitespace();
    if (raw[pos] === "]") {
      pos += 1;

      return [];
    }
    const items: T[] = [];
    while (true) {
      items.push(readItem());
      skipWhitespace();
      if (raw[pos] === ",") {
        pos += 1;

        continue;
      }
      if (raw[pos] === "]") {
        pos += 1;

        return items;
      }

      throw new Error(
        `expected ',' or ']' at offset ${pos} in derivation header`,
      );
    }
  }

  function skipInputDrvs(): boolean {
    expect("[");
    skipWhitespace();
    if (raw[pos] === "]") {
      pos += 1;

      return false;
    }
    const stack: ("[" | "(")[] = ["["];
    while (pos < raw.length) {
      const ch = raw[pos];
      if (ch === '"') {
        readString();

        continue;
      }
      if (ch === "[" || ch === "(") {
        stack.push(ch);
      } else if (ch === "]") {
        if (stack.pop() !== "[") {
          throw new Error(`unexpected ']' at offset ${pos} in inputDrvs`);
        }
        if (stack.length === 0) {
          pos += 1;

          return true;
        }
      } else if (ch === ")" && stack.pop() !== "(") {
        throw new Error(`unexpected ')' at offset ${pos} in inputDrvs`);
      }
      pos += 1;
    }

    throw new Error("unterminated inputDrvs in derivation header");
  }

  skipWhitespace();
  if (!raw.startsWith("Derive(", pos)) {
    throw new Error("invalid derivation header: expected 'Derive('");
  }
  pos += "Derive(".length;

  const outputs = readList<DerivationOutputSpec>(() => {
    expect("(");
    const name = readString();
    expect(",");
    const path = readString();
    expect(",");
    const hashAlgo = readString();
    expect(",");
    const hash = readString();
    expect(")");

    return { name, path, hashAlgo, hash };
  });
  expect(",");
  const hasInputDrvs = skipInputDrvs();
  expect(",");
  const inputSrcs = readList(readString);

  return { outputs, hasInputDrvs, inputSrcs };
}

export const isFixedOutputDerivation = (drv: ParsedDerivationHeader): boolean =>
  drv.outputs.length > 0 && drv.outputs.some((output) => output.hash !== "");

export const hasUnresolvedOutput = (drv: ParsedDerivationHeader): boolean =>
  drv.outputs.some((output) => output.path === "" && output.hash === "");

export const hasFloatingCaOutput = (drv: ParsedDerivationHeader): boolean =>
  drv.outputs.some(
    (output) =>
      output.path === "" && output.hashAlgo !== "" && output.hash === "",
  );
