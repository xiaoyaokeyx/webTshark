import test from "node:test";
import assert from "node:assert/strict";
import { formatStreamChunks, streamFormatGroups } from "../src/streamEncoding.js";

const chunk = (hex, direction = "client") => ({ hex, direction });

test("follow stream decodes Chinese payloads from raw bytes", () => {
  const bytes = [chunk("c4e3bac3")]; // 你好 in GB2312/GBK
  for (const encoding of ["gb2312", "gbk", "gb18030"])
    assert.equal(formatStreamChunks(bytes, encoding)[0].displayText, "你好");
  assert.equal(formatStreamChunks(bytes, "utf-8")[0].displayText.includes("�"), true);
});

test("follow stream keeps separate decoder state for both directions", () => {
  const chunks = [chunk("e4bd"), chunk("e4b8ad", "server"), chunk("a0")];
  assert.deepEqual(
    formatStreamChunks(chunks, "utf-8").map((item) => item.displayText),
    ["", "中", "你"],
  );
});

test("follow stream handles UTF-16 BOMs, ASCII, EBCDIC and strict Latin-1", () => {
  assert.equal(formatStreamChunks([chunk("feff4f60")], "utf-16")[0].displayText, "你");
  assert.equal(formatStreamChunks([chunk("fffe604f")], "utf-16")[0].displayText, "你");
  assert.equal(formatStreamChunks([chunk("41ff0a")], "ascii")[0].displayText, "A.\n");
  assert.equal(formatStreamChunks([chunk("c8c5d3d3d6")], "ebcdic")[0].displayText, "HELLO");
  assert.equal(formatStreamChunks([chunk("80")], "iso-8859-1")[0].displayText, "\u0080");
  assert.equal(formatStreamChunks([chunk("80")], "windows-1252")[0].displayText, "€");
});

test("follow stream exposes available encodings and hex output", () => {
  const choices = streamFormatGroups.flatMap((group) => group.items.map((item) => item.value));
  for (const choice of ["utf-8", "gbk", "gb2312", "gb18030", "big5", "shift_jis", "euc-kr", "hex"])
    assert.ok(choices.includes(choice), choice);
  assert.equal(formatStreamChunks([chunk("41424344")], "hex")[0].displayText, "41 42 43 44");
});
