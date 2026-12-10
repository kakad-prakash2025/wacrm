import crypto from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import {
  decrypt,
  encrypt,
  inspectEncryptionKey,
  isLegacyFormat,
} from "./encryption";

const KEY_HEX = process.env.ENCRYPTION_KEY!;

function cbcEncryptLegacy(plaintext: string): string {
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv(
    "aes-256-cbc",
    Buffer.from(KEY_HEX, "hex"),
    iv,
  );
  let ct = cipher.update(plaintext, "utf8", "hex");
  ct += cipher.final("hex");
  return `${iv.toString("hex")}:${ct}`;
}

describe("encryption", () => {
  describe("encrypt / decrypt round-trip", () => {
    it("recovers the original plaintext", () => {
      const ct = encrypt("EAAG... fake WhatsApp token");
      expect(decrypt(ct)).toBe("EAAG... fake WhatsApp token");
    });

    it("produces three colon-separated parts (GCM)", () => {
      const ct = encrypt("anything");
      expect(ct.split(":")).toHaveLength(3);
    });

    it("uses a fresh IV per encrypt so identical plaintexts produce different ciphertexts", () => {
      const a = encrypt("same input");
      const b = encrypt("same input");
      expect(a).not.toBe(b);
      expect(decrypt(a)).toBe("same input");
      expect(decrypt(b)).toBe("same input");
    });

    it("roundtrips empty string", () => {
      const ct = encrypt("");
      expect(decrypt(ct)).toBe("");
    });

    it("roundtrips multibyte UTF-8", () => {
      const ct = encrypt("token-✓-🔐-žąsis");
      expect(decrypt(ct)).toBe("token-✓-🔐-žąsis");
    });
  });

  describe("GCM authentication", () => {
    it("rejects ciphertext tampered after encryption", () => {
      const ct = encrypt("secret");
      const [ivHex, ctHex, tagHex] = ct.split(":");
      // Flip a byte in the ciphertext body — auth tag will mismatch.
      const tamperedCtHex =
        (parseInt(ctHex.slice(0, 2), 16) ^ 0xff).toString(16).padStart(2, "0") +
        ctHex.slice(2);
      expect(() =>
        decrypt(`${ivHex}:${tamperedCtHex}:${tagHex}`),
      ).toThrow();
    });

    it("rejects a swapped auth tag", () => {
      const ct = encrypt("secret");
      const [ivHex, ctHex] = ct.split(":");
      const bogusTag = "00".repeat(16);
      expect(() => decrypt(`${ivHex}:${ctHex}:${bogusTag}`)).toThrow();
    });

    it("rejects a GCM IV of the wrong length", () => {
      const ct = encrypt("secret");
      const [, ctHex, tagHex] = ct.split(":");
      const shortIv = "00".repeat(8); // 8 bytes ≠ 12
      expect(() => decrypt(`${shortIv}:${ctHex}:${tagHex}`)).toThrow(
        /GCM IV length/,
      );
    });

    it("rejects a GCM auth tag of the wrong length", () => {
      const ct = encrypt("secret");
      const [ivHex, ctHex] = ct.split(":");
      const shortTag = "00".repeat(8); // 8 bytes ≠ 16
      expect(() => decrypt(`${ivHex}:${ctHex}:${shortTag}`)).toThrow(
        /auth-tag length/,
      );
    });
  });

  describe("legacy CBC compatibility (read-only)", () => {
    it("decrypts a CBC blob produced by the previous codepath", () => {
      const legacy = cbcEncryptLegacy("old-token");
      expect(decrypt(legacy)).toBe("old-token");
    });

    it("rejects a CBC blob with the wrong IV length", () => {
      // 8-byte IV (16 hex chars) instead of 16 bytes.
      const bogus = "00".repeat(8) + ":" + "00".repeat(16);
      expect(() => decrypt(bogus)).toThrow(/CBC IV length/);
    });
  });

  describe("format detection", () => {
    it("isLegacyFormat returns true for two-part CBC strings", () => {
      const legacy = cbcEncryptLegacy("anything");
      expect(isLegacyFormat(legacy)).toBe(true);
    });

    it("isLegacyFormat returns false for three-part GCM strings", () => {
      const modern = encrypt("anything");
      expect(isLegacyFormat(modern)).toBe(false);
    });
  });

  describe("malformed input", () => {
    it("throws on a single-token blob (no colons)", () => {
      expect(() => decrypt("not-encrypted-at-all")).toThrow(
        /unrecognised format/,
      );
    });

    it("throws on a four-part blob", () => {
      expect(() => decrypt("aa:bb:cc:dd")).toThrow(/unrecognised format/);
    });
  });

  describe("ENCRYPTION_KEY validation and safe diagnostics", () => {
    it("accepts a valid 64-character hex string and decodes to 32 bytes", () => {
      expect(inspectEncryptionKey("a".repeat(64))).toEqual({
        exists: true,
        length: 64,
        passesHexValidation: true,
        decodesTo32Bytes: true,
      });
    });

    it("reports missing, wrong-length, and non-hex keys safely", () => {
      expect(inspectEncryptionKey(undefined)).toEqual({
        exists: false,
        length: 0,
        passesHexValidation: false,
        decodesTo32Bytes: false,
      });
      expect(inspectEncryptionKey("abcd")).toEqual({
        exists: true,
        length: 4,
        passesHexValidation: false,
        decodesTo32Bytes: false,
      });
      expect(inspectEncryptionKey(`"${"a".repeat(64)}"`)).toEqual({
        exists: true,
        length: 66,
        passesHexValidation: false,
        decodesTo32Bytes: false,
      });
      expect(inspectEncryptionKey("z".repeat(64))).toEqual({
        exists: true,
        length: 64,
        passesHexValidation: false,
        decodesTo32Bytes: false,
      });
    });

    it("reads process.env.ENCRYPTION_KEY dynamically at runtime", () => {
      const original = process.env.ENCRYPTION_KEY;
      const altKey = "b".repeat(64);
      try {
        process.env.ENCRYPTION_KEY = altKey;
        const ct = encrypt("runtime-check");
        expect(decrypt(ct)).toBe("runtime-check");
      } finally {
        process.env.ENCRYPTION_KEY = original;
      }
    });

    it("logs only safe diagnostics and never exposes the key when invalid", () => {
      const original = process.env.ENCRYPTION_KEY;
      const badSecret = "not-a-valid-secret-value-12345";
      const spy = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        process.env.ENCRYPTION_KEY = badSecret;
        expect(() => encrypt("token")).toThrow(/Invalid ENCRYPTION_KEY/);
        expect(spy).toHaveBeenCalledTimes(1);
        const logged = spy.mock.calls[0];
        expect(logged[1]).toEqual({
          exists: true,
          length: badSecret.length,
          passesHexValidation: false,
          decodesTo32Bytes: false,
        });
        expect(JSON.stringify(logged)).not.toContain(badSecret);
      } finally {
        spy.mockRestore();
        process.env.ENCRYPTION_KEY = original;
      }
    });
  });
});
