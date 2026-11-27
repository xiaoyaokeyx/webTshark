// Follow Stream receives raw bytes as hex. Decode those bytes when the user
// changes the character set; the server's UTF-8 preview cannot be re-encoded.
const codecGroups = [
  ["常用", [
    ["UTF-8", "utf-8"], ["GBK", "gbk"], ["GB2312", "gb2312"],
    ["GB18030", "gb18030"], ["UTF-16", "utf-16"],
    ["UTF-16LE", "utf-16le"], ["UTF-16BE", "utf-16be"],
    ["US-ASCII", "ascii"], ["EBCDIC (IBM037)", "ebcdic"],
  ]],
  ["东亚字符集", [
    ["Big5", "big5"], ["Shift_JIS", "shift_jis"],
    ["EUC-JP", "euc-jp"], ["ISO-2022-JP", "iso-2022-jp"],
    ["EUC-KR", "euc-kr"],
  ]],
  ["Windows 字符集", [
    ...[1250, 1251, 1252, 1253, 1254, 1255, 1256, 1257, 1258, 874]
      .map((page) => [`Windows-${page}`, `windows-${page}`]),
  ]],
  ["ISO 与其他单字节字符集", [
    ...[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 14, 15, 16]
      .map((page) => [`ISO-8859-${page}`, `iso-8859-${page}`]),
    ["KOI8-R", "koi8-r"], ["KOI8-U", "koi8-u"],
    ["IBM866", "ibm866"], ["Macintosh", "macintosh"],
    ["Mac Cyrillic", "x-mac-cyrillic"],
  ]],
  ["原始数据", [["HEX（十六进制）", "hex"]]],
];

const builtinFormats = new Set(["ascii", "ebcdic", "hex", "iso-8859-1"]);

export const streamFormatGroups = codecGroups.map(([label, items]) => ({
  label,
  items: items
    .filter(([, value]) => {
      if (builtinFormats.has(value)) return true;
      try {
        new TextDecoder(value === "utf-16" ? "utf-16le" : value);
        return true;
      } catch {
        return false;
      }
    })
    .map(([name, value]) => ({ name, value })),
})).filter((group) => group.items.length);

// IBM037 is the EBCDIC code page used for the fixed EBCDIC display option.
const ebcdic037 =
  "\u0000\u0001\u0002\u0003\u009c\u0009\u0086\u007f\u0097\u008d\u008e\u000b\u000c\u000d\u000e\u000f\u0010\u0011\u0012\u0013\u009d\u0085\u0008\u0087\u0018\u0019\u0092\u008f\u001c\u001d\u001e\u001f" +
  "\u0080\u0081\u0082\u0083\u0084\u000a\u0017\u001b\u0088\u0089\u008a\u008b\u008c\u0005\u0006\u0007\u0090\u0091\u0016\u0093\u0094\u0095\u0096\u0004\u0098\u0099\u009a\u009b\u0014\u0015\u009e\u001a" +
  "\u0020\u00a0\u00e2\u00e4\u00e0\u00e1\u00e3\u00e5\u00e7\u00f1\u00a2\u002e\u003c\u0028\u002b\u007c\u0026\u00e9\u00ea\u00eb\u00e8\u00ed\u00ee\u00ef\u00ec\u00df\u0021\u0024\u002a\u0029\u003b\u00ac" +
  "\u002d\u002f\u00c2\u00c4\u00c0\u00c1\u00c3\u00c5\u00c7\u00d1\u00a6\u002c\u0025\u005f\u003e\u003f\u00f8\u00c9\u00ca\u00cb\u00c8\u00cd\u00ce\u00cf\u00cc\u0060\u003a\u0023\u0040\u0027\u003d\u0022" +
  "\u00d8\u0061\u0062\u0063\u0064\u0065\u0066\u0067\u0068\u0069\u00ab\u00bb\u00f0\u00fd\u00fe\u00b1\u00b0\u006a\u006b\u006c\u006d\u006e\u006f\u0070\u0071\u0072\u00aa\u00ba\u00e6\u00b8\u00c6\u00a4" +
  "\u00b5\u007e\u0073\u0074\u0075\u0076\u0077\u0078\u0079\u007a\u00a1\u00bf\u00d0\u00dd\u00de\u00ae\u005e\u00a3\u00a5\u00b7\u00a9\u00a7\u00b6\u00bc\u00bd\u00be\u005b\u005d\u00af\u00a8\u00b4\u00d7" +
  "\u007b\u0041\u0042\u0043\u0044\u0045\u0046\u0047\u0048\u0049\u00ad\u00f4\u00f6\u00f2\u00f3\u00f5\u007d\u004a\u004b\u004c\u004d\u004e\u004f\u0050\u0051\u0052\u00b9\u00fb\u00fc\u00f9\u00fa\u00ff" +
  "\u005c\u00f7\u0053\u0054\u0055\u0056\u0057\u0058\u0059\u005a\u00b2\u00d4\u00d6\u00d2\u00d3\u00d5\u0030\u0031\u0032\u0033\u0034\u0035\u0036\u0037\u0038\u0039\u00b3\u00db\u00dc\u00d9\u00da\u009f";

function bytesFromHex(hex) {
  const bytes = new Uint8Array(Math.floor(hex.length / 2));
  for (let i = 0; i < bytes.length; i++)
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

function singleByteText(bytes, format) {
  let result = "";
  for (let offset = 0; offset < bytes.length; offset += 4096) {
    const symbols = [];
    for (const byte of bytes.subarray(offset, offset + 4096)) {
      if (format === "ascii") {
        const printable = byte === 9 || byte === 10 || byte === 13 ||
          (byte >= 32 && byte <= 126);
        symbols.push(printable ? String.fromCharCode(byte) : ".");
      } else if (format === "ebcdic") symbols.push(ebcdic037[byte]);
      else symbols.push(String.fromCharCode(byte)); // Strict ISO-8859-1.
    }
    result += symbols.join("");
  }
  return result;
}

function utf16Encoding(chunks, direction) {
  let prefix = "";
  for (const chunk of chunks) {
    if (chunk.direction !== direction) continue;
    prefix += chunk.hex.slice(0, 4 - prefix.length);
    if (prefix.length >= 4) break;
  }
  return prefix.toLowerCase() === "feff" ? "utf-16be" : "utf-16le";
}

export function formatStreamChunks(chunks, format = "utf-8") {
  const decoders = new Map();
  const lastByDirection = new Map();
  const formatted = chunks.map((chunk, index) => {
    const bytes = bytesFromHex(chunk.hex);
    let displayText;
    if (format === "hex") {
      displayText = chunk.hex.match(/.{1,32}/g)
        ?.map((row) => row.match(/.{2}/g).join(" ")).join("\n") || "";
    } else if (["ascii", "ebcdic", "iso-8859-1"].includes(format)) {
      displayText = singleByteText(bytes, format);
    } else {
      if (!decoders.has(chunk.direction)) {
        const encoding = format === "utf-16"
          ? utf16Encoding(chunks, chunk.direction) : format;
        decoders.set(chunk.direction, new TextDecoder(encoding));
      }
      displayText = decoders.get(chunk.direction).decode(bytes, { stream: true });
      lastByDirection.set(chunk.direction, index);
    }
    return { ...chunk, displayText };
  });
  for (const [direction, decoder] of decoders) {
    const index = lastByDirection.get(direction);
    formatted[index].displayText += decoder.decode();
  }
  return formatted;
}
