import { program } from "commander";

import { BaseProgram } from "./base-program";
import { ServeCommand } from "./commands/serve.command";
import { OssServeConfigurator } from "./oss-serve-configurator";
import { ServiceContainer } from "./service-container/service-container";
import { CliUtils } from "./utils";

const writeLn = CliUtils.writeLn;

export class ServeProgram extends BaseProgram {
  constructor(
    serviceContainer: ServiceContainer,
    private configurator: OssServeConfigurator,
  ) {
    super(serviceContainer);
  }

  register() {
    program
      .command("serve")
      .description("Start a RESTful API webserver.")
      .option("--hostname <hostname>", "The hostname to bind your API webserver to.")
      .option("--port <port>", "The port to run your API webserver on.")
      .option(
        "--allowed-host <hostname>",
        "An extra DNS name, without port, that clients may use in the Host header. Repeat for more names.",
        (value: string, previous: string[]) => previous.concat([value]),
        [],
      )
      .option(
        "--disable-origin-protection",
        "If set, allows requests with origin header. Warning, this option exists for backwards compatibility reasons and exposes your environment to known CSRF attacks.",
      )
      .on("--help", () => {
        writeLn("\n  Notes:");
        writeLn("");
        writeLn("    Default hostname is `localhost`.");
        writeLn("    Use hostname `all` for no hostname binding.");
        writeLn(
          "    With hostname `all`, requests must use an IP address, `localhost` or this machine's",
        );
        writeLn("    hostname in the Host header. Use `--allowed-host` to accept other names.");
        writeLn("    Default port is `8087`.");
        writeLn("");
        writeLn("  Examples:");
        writeLn("");
        writeLn("    bw serve");
        writeLn("    bw serve --port 8080");
        writeLn("    bw serve --hostname bwapi.mydomain.com --port 80");
        writeLn("    bw serve --hostname all --allowed-host bw-cli");
        writeLn("", true);
      })
      .action(async (cmd) => {
        await this.exitIfNotAuthed();
        const command = new ServeCommand(this.serviceContainer, this.configurator);
        const response = await command.run(cmd);
        this.processResponse(response);
      });
  }
}
