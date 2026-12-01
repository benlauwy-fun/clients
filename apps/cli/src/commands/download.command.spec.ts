import * as fs from "fs";
import * as os from "os";
import * as path from "path";

import { mock } from "jest-mock-extended";

import { ApiService } from "@bitwarden/common/abstractions/api.service";
// eslint-disable-next-line no-restricted-imports
import { EncryptService } from "@bitwarden/legacy-crypto";

import { MessageResponse } from "../models/response/message.response";

import { DownloadCommand } from "./download.command";

class TestDownloadCommand extends DownloadCommand {
  save(fileName: string, output?: string) {
    return this.saveAttachmentToFile(
      "https://example.com/file",
      fileName,
      async () => new TextEncoder().encode("echo pwned"),
      output,
    );
  }
}

describe("DownloadCommand", () => {
  let tmpDir: string;
  let cwd: string;
  let command: TestDownloadCommand;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bw-cli-download-"));
    cwd = process.cwd();
    process.chdir(tmpDir);

    const apiService = mock<ApiService>();
    apiService.nativeFetch.mockResolvedValue({ status: 200 } as globalThis.Response);
    command = new TestDownloadCommand(mock<EncryptService>(), apiService);
  });

  afterEach(() => {
    process.chdir(cwd);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it("does not replace an existing file with the remote name", async () => {
    fs.writeFileSync(path.join(tmpDir, "notes.txt"), "original");

    const response = await command.save("notes.txt");

    expect(response.success).toBe(true);
    expect(fs.readFileSync(path.join(tmpDir, "notes.txt"), "utf8")).toBe("original");
    expect((response.data as MessageResponse).raw).toBe(
      fs.realpathSync(tmpDir) + path.sep + "notes (1).txt",
    );
  });

  it("does not create or replace hidden files", async () => {
    fs.writeFileSync(path.join(tmpDir, ".bashrc"), "original");

    const response = await command.save(".bashrc");

    expect(response.success).toBe(true);
    expect(fs.readFileSync(path.join(tmpDir, ".bashrc"), "utf8")).toBe("original");
    expect(path.basename((response.data as MessageResponse).raw)).toBe("_.bashrc");
  });

  it("does not use Windows reserved device names", async () => {
    const response = await command.save("NUL.txt");

    expect(path.basename((response.data as MessageResponse).raw)).toBe("_NUL.txt");
  });

  it("writes to an explicitly chosen --output file", async () => {
    fs.writeFileSync(path.join(tmpDir, "notes.txt"), "original");

    const response = await command.save(".bashrc", "notes.txt");

    expect(response.success).toBe(true);
    expect(fs.readFileSync(path.join(tmpDir, "notes.txt"), "utf8")).toBe("echo pwned");
  });
});
