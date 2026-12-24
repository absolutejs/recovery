import { test, expect } from "bun:test";
import { verifyBlobRelease } from "../src/index";
test.skipIf(!process.env.EVIDENCE_SET)(
  "only exact full-set evidence unlocks a pin",
  async () => {
    const c = await Bun.file(process.env.EVIDENCE_SET!).json();
    expect(verifyBlobRelease(c, c.backup, c.drill, c.pin)).toBe(true);
    expect(verifyBlobRelease(c, c.backup, c.drill, "a".repeat(64))).toBe(false);
    expect(
      verifyBlobRelease(
        { ...c, drillPublicKey: c.writerPublicKey },
        c.backup,
        c.drill,
        c.pin,
      ),
    ).toBe(false);
  },
);
