import { DurableObjectSqlDriver } from "../../../src/hosts/cloudflare/do-sql-driver.js";
import { fixtureHost } from "./host.js";

export class IntegrationDO {
  private readonly handler: ReturnType<typeof fixtureHost>;

  constructor(state: DurableObjectState) {
    this.handler = fixtureHost(new DurableObjectSqlDriver(state.storage as never));
  }
  fetch(request: Request) { return this.handler(request); }
}

export default {
  fetch(request: Request, env: { LEDGER: DurableObjectNamespace }) {
    return env.LEDGER.get(env.LEDGER.idFromName("test")).fetch(request);
  }
};
