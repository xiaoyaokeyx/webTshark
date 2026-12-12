import test from "node:test";
import assert from "node:assert/strict";
import {
  createSequenceTracker,
  observeSequence,
  decodeG711,
  validateConfig,
} from "../server/rtp.mjs";
import { initEngine, suggestFields } from "../server/engine.mjs";
import { buildDemoPcap } from "../server/fixtures.mjs";
import { startTestServer, waitCapture } from "./helpers.mjs";

test("RTP sequence tracker initializes per-segment counters without NaN", () => {
  const tracker = createSequenceTracker({ retainObservations: false });
  observeSequence(tracker, 100);
  observeSequence(tracker, 100); // duplicate
  observeSequence(tracker, 102);
  observeSequence(tracker, 101); // reordered
  // Large backwards jump triggers new segment
  observeSequence(tracker, 5000);
  observeSequence(tracker, 10);
  observeSequence(tracker, 10);
  assert.equal(tracker.segments.length, 2);
  assert.equal(tracker.segments[0].unique, 4);
  assert.equal(tracker.segments[0].duplicates, 1);
  assert.equal(tracker.segments[0].reordered, 1);
  assert.equal(tracker.segments[1].unique, 1);
  assert.equal(tracker.segments[1].duplicates, 1);
  assert.equal(tracker.segments[1].reordered, 0);
});

test("G.711 lookup tables match reference PCMU and PCMA formulas for all 256 bytes", () => {
  for (let byte = 0; byte < 256; byte++) {
    const u = ~byte & 255;
    let un = ((u & 15) << 3) + 132;
    un <<= (u & 112) >> 4;
    const expectedU = u & 128 ? 132 - un : un - 132;
    assert.equal(decodeG711(byte, "PCMU"), expectedU);

    const a = byte ^ 0x55;
    let an = (a & 15) << 4;
    const seg = (a & 112) >> 4;
    an += seg ? 264 : 8;
    if (seg > 1) an <<= seg - 1;
    const expectedA = a & 128 ? an : -an;
    assert.equal(decodeG711(byte, "PCMA"), expectedA);
  }
});

test("suggestFields binary search returns bounded prefix matches", async () => {
  await initEngine();
  const matches = suggestFields("sip.");
  assert.ok(matches.length > 0 && matches.length <= 30);
  assert.ok(matches.every((name) => name.startsWith("sip.")));
});

test("POST export, fast locate, audio param validation, and remote :5173 origin guard", async () => {
  const server = await startTestServer();
  try {
    // Untrusted remote origin on dev port 5173 must be rejected
    const remoteDev = await fetch(server.base + "/api/health", {
      headers: { Origin: "http://evil.example:5173" },
    });
    assert.equal(remoteDev.status, 403);

    const uploadRes = await fetch(server.base + "/api/captures", {
      method: "POST",
      headers: { "X-File-Name": "opt-test.pcap" },
      body: buildDemoPcap(),
    });
    assert.equal(uploadRes.status, 202);
    const capture = await waitCapture(server.base, (await uploadRes.json()).id);
    assert.equal(capture.status, "ready");

    // Fast locate by number
    const byNum = await fetch(
      `${server.base}/api/captures/${capture.id}/locate?mode=number&no=150&size=50`,
    ).then((r) => r.json());
    assert.equal(byNum.no, 150);
    assert.equal(byNum.page, 2);

    // Fast locate by time
    const byTime = await fetch(
      `${server.base}/api/captures/${capture.id}/locate?mode=time&time=0.001&size=100`,
    ).then((r) => r.json());
    assert.ok(byTime.no >= 1);

    // Locate search advances past current packet number
    const firstSip = await fetch(
      `${server.base}/api/captures/${capture.id}/locate?mode=search&no=0&text=invite&size=100`,
    ).then((r) => r.json());
    const nextSip = await fetch(
      `${server.base}/api/captures/${capture.id}/locate?mode=search&no=${firstSip.no}&text=sip&size=100`,
    ).then((r) => r.json());
    assert.ok(nextSip.no > firstSip.no);

    // POST /export supports JSON body filter
    const exported = await fetch(
      `${server.base}/api/captures/${capture.id}/export`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ filter: "frame.number in {1, 2, 3}" }),
      },
    );
    assert.equal(exported.status, 200);
    assert.ok((await exported.arrayBuffer()).byteLength > 24);

    // Invalid stream parameter rejected before Content-Disposition header
    const badAudio = await fetch(
      `${server.base}/api/captures/${capture.id}/audio?stream=0%22%3Bevil`,
    );
    assert.equal(badAudio.status, 400);
  } finally {
    await server.stop();
  }
});

test("locate search supports text, hex, display filter, prev/wrap, and expanded decodeAs protocols", async () => {
  const validated = validateConfig({
    ports: [],
    mappings: [],
    decodeAs: [
      { transport: "tcp", port: 1883, protocol: "mqtt" },
      { transport: "udp", port: 554, protocol: "rtsp" },
      { transport: "tcp", port: 3868, protocol: "diameter" },
    ],
  });
  assert.equal(validated.decodeAs.length, 3);

  const server = await startTestServer();
  try {
    const demoRes = await fetch(`${server.base}/api/demo`, { method: "POST" });
    assert.equal(demoRes.status, 202);
    const created = await demoRes.json();
    const capture = await waitCapture(server.base, created.id);

    // 1. Text search forward + wrap-around
    const textNext = await fetch(
      `${server.base}/api/captures/${capture.id}/locate?mode=search&searchType=text&text=HTTP&no=0&direction=next&size=10`,
    );
    assert.equal(textNext.status, 200);
    const textNextData = await textNext.json();
    assert.ok(textNextData.no >= 1);
    assert.ok(textNextData.totalMatches >= 1);

    // 2. Text search prev from frame 1 wraps to last match
    const textPrevWrap = await fetch(
      `${server.base}/api/captures/${capture.id}/locate?mode=search&searchType=text&text=HTTP&no=1&direction=prev&wrap=1&size=10`,
    );
    assert.equal(textPrevWrap.status, 200);
    const textPrevData = await textPrevWrap.json();
    assert.equal(textPrevData.wrapped, true);
    assert.ok(textPrevData.no >= textNextData.no);

    // 3. Hex search for "HTTP" (48 54 54 50)
    const hexRes = await fetch(
      `${server.base}/api/captures/${capture.id}/locate?mode=search&searchType=hex&text=48+54+54+50&no=0&direction=next&size=10`,
    );
    assert.equal(hexRes.status, 200);
    const hexData = await hexRes.json();
    assert.ok(hexData.no >= 1);

    // 4. Invalid hex returns 400
    const badHex = await fetch(
      `${server.base}/api/captures/${capture.id}/locate?mode=search&searchType=hex&text=48Z&no=0`,
    );
    assert.equal(badHex.status, 400);

    // 5. Display filter jump search
    const filterRes = await fetch(
      `${server.base}/api/captures/${capture.id}/locate?mode=search&searchType=filter&text=http&no=0&direction=next&size=10`,
    );
    assert.equal(filterRes.status, 200);
    const filterData = await filterRes.json();
    assert.ok(filterData.no >= 1);
  } finally {
    await server.stop();
  }
});

