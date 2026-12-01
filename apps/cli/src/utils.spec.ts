import * as fs from "fs";
import * as os from "os";
import * as path from "path";

import { CliUtils } from "./utils";

describe("CliUtils.convertBooleanOption", () => {
  describe("native booleans (commander argv flow)", () => {
    it("returns true for true", () => {
      expect(CliUtils.convertBooleanOption(true)).toBe(true);
    });

    it("returns false for false", () => {
      expect(CliUtils.convertBooleanOption(false)).toBe(false);
    });
  });

  describe("string values (serve query parameters)", () => {
    it('returns true for "true"', () => {
      expect(CliUtils.convertBooleanOption("true")).toBe(true);
    });

    it('returns false for "false"', () => {
      expect(CliUtils.convertBooleanOption("false")).toBe(false);
    });

    it('is case-insensitive for "TRUE"', () => {
      expect(CliUtils.convertBooleanOption("TRUE")).toBe(true);
    });

    it('is case-insensitive for "False"', () => {
      expect(CliUtils.convertBooleanOption("False")).toBe(false);
    });

    it("returns true for empty string (flag present without value)", () => {
      expect(CliUtils.convertBooleanOption("")).toBe(true);
    });

    it('returns false for unrelated strings like "yes"', () => {
      expect(CliUtils.convertBooleanOption("yes")).toBe(false);
    });
  });

  describe("nullish and other values", () => {
    it("returns false for undefined", () => {
      expect(CliUtils.convertBooleanOption(undefined)).toBe(false);
    });

    it("returns false for null", () => {
      expect(CliUtils.convertBooleanOption(null)).toBe(false);
    });

    it("returns false for the number 0", () => {
      expect(CliUtils.convertBooleanOption(0)).toBe(false);
    });

    it("returns false for the number 1", () => {
      expect(CliUtils.convertBooleanOption(1)).toBe(false);
    });
  });
});

describe("CliUtils.sanitizeRemoteFileName", () => {
  it.each([
    ["report.pdf", "report.pdf"],
    [".bashrc", "_.bashrc"],
    ["../../.zshenv", "_.zshenv"],
    ["dir\\.profile", "_.profile"],
    ["CON", "_CON"],
    ["nul.txt", "_nul.txt"],
    ["com1.log", "_com1.log"],
    ["a<b>c:d.txt", "a_b_c_d.txt"],
    ["line\nbreak.txt", "line_break.txt"],
    ["name. ", "name"],
    ["..", "fallback"],
    ["", "fallback"],
    [null, "fallback"],
  ])("maps %p to %p", (input, expected) => {
    expect(CliUtils.sanitizeRemoteFileName(input as string, "fallback")).toBe(expected);
  });
});

describe("CliUtils.saveFile", () => {
  let tmpDir: string;
  let cwd: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bw-cli-savefile-"));
    cwd = process.cwd();
    process.chdir(tmpDir);
  });

  afterEach(() => {
    process.chdir(cwd);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it("does not replace an existing file when preventOverwrite is set", async () => {
    fs.writeFileSync(path.join(tmpDir, "notes.txt"), "original");

    const first = await CliUtils.saveFile("new", null, "notes.txt", true);
    const second = await CliUtils.saveFile("newer", "", "notes.txt", true);

    expect(fs.readFileSync(path.join(tmpDir, "notes.txt"), "utf8")).toBe("original");
    expect(path.basename(first)).toBe("notes (1).txt");
    expect(fs.readFileSync(first, "utf8")).toBe("new");
    expect(path.basename(second)).toBe("notes (2).txt");
  });

  it("does not replace an existing file in an --output directory when preventOverwrite is set", async () => {
    const outDir = path.join(tmpDir, "out") + path.sep;
    fs.mkdirSync(outDir);
    fs.writeFileSync(path.join(outDir, "notes.txt"), "original");

    const saved = await CliUtils.saveFile("new", outDir, "notes.txt", true);

    expect(fs.readFileSync(path.join(outDir, "notes.txt"), "utf8")).toBe("original");
    expect(path.basename(saved)).toBe("notes (1).txt");
  });

  it("writes to an explicitly named --output file even if it exists", async () => {
    fs.writeFileSync(path.join(tmpDir, "notes.txt"), "original");

    const saved = await CliUtils.saveFile("new", "notes.txt", "remote.txt", true);

    expect(path.basename(saved)).toBe("notes.txt");
    expect(fs.readFileSync(saved, "utf8")).toBe("new");
  });

  it("keeps overwriting by default for locally chosen names", async () => {
    fs.writeFileSync(path.join(tmpDir, "export.json"), "original");

    const saved = await CliUtils.saveFile("new", null, "export.json");

    expect(path.basename(saved)).toBe("export.json");
    expect(fs.readFileSync(saved, "utf8")).toBe("new");
  });
});
