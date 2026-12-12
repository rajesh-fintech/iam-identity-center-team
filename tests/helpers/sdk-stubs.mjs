// Stand-ins for the npm packages the session activity Lambdas import, so their
// handlers can be exercised with plain `node --test`: no node_modules, no
// network, no experimental flag.
//
//  - ES modules (teamgetLogs): a resolve hook points each stubbed package at a
//    generated module that re-exports whatever the test put on globalThis. The
//    hook is registered with module.registerHooks() (Node >= 22.15), or with
//    module.register() on older releases (Node >= 20.6).
//  - CommonJS (teamqueryLogs): Module._load is wrapped for the same packages.
import Module, { register } from "node:module";

const KEY = "__teamSdkStubs";

/** Every AWS call the code under test made, and how the fakes should answer. */
export const makeState = () => ({
  // AppSync operations, in order: { op, query, variables, url, signed }
  graphql: [],
  // CloudTrail / DynamoDB commands, in order: { name, input }
  sent: [],
  // (operationName, variables) => data, or throw
  onGraphql: () => ({}),
  // (commandName, input) => response, or throw
  onSend: () => ({}),
});

const command = (name) =>
  class {
    constructor(input) {
      this.name = name;
      this.input = input;
    }
  };

const client = (state) =>
  class {
    constructor(config) {
      this.config = config;
    }
    async send(cmd) {
      state.sent.push({ name: cmd.name, input: cmd.input });
      return state.onSend(cmd.name, cmd.input);
    }
  };

const OPERATION = /\b(getRequests|updateSessions|deleteSessions)\(/;

export const makeStubs = (state) => ({
  "@aws-sdk/client-cloudtrail": {
    CloudTrailClient: client(state),
    StartQueryCommand: command("StartQuery"),
    DescribeQueryCommand: command("DescribeQuery"),
    CancelQueryCommand: command("CancelQuery"),
    GetQueryResultsCommand: command("GetQueryResults"),
  },
  "@aws-sdk/client-dynamodb": {
    DynamoDBClient: client(state),
    GetItemCommand: command("GetItem"),
  },
  "@aws-crypto/sha256-js": { default: { Sha256: class {} }, Sha256: class {} },
  "@aws-sdk/credential-provider-node": {
    defaultProvider: () => async () => ({ accessKeyId: "AKIDTEST", secretAccessKey: "test" }),
  },
  "@aws-sdk/signature-v4": {
    SignatureV4: class {
      constructor(config) {
        this.config = config;
      }
      async sign(request) {
        return {
          ...request,
          headers: { ...request.headers, authorization: `AWS4-HMAC-SHA256 stub/${this.config.service}` },
        };
      }
    },
  },
  "@aws-sdk/protocol-http": {
    HttpRequest: class {
      constructor(options) {
        Object.assign(this, options);
      }
    },
  },
  "node-fetch": {
    Request: class {
      constructor(url, init) {
        this.url = String(url);
        Object.assign(this, init);
      }
    },
    default: async (request) => {
      const { query, variables } = JSON.parse(request.body);
      const op = (OPERATION.exec(query) || [])[1];
      state.graphql.push({
        op,
        query,
        variables,
        url: request.url,
        signed: Boolean(request.headers?.authorization),
      });
      return {
        json: async () => {
          try {
            return { data: await state.onGraphql(op, variables) };
          } catch (err) {
            return { data: null, errors: [{ message: err.message }] };
          }
        },
      };
    },
  },
});

const EXPORTS = Object.fromEntries(
  Object.entries(makeStubs(makeState())).map(([name, exports]) => [name, Object.keys(exports)])
);

let hooked = false;

/**
 * Make `import` and `require` of the stubbed packages resolve to fakes driven
 * by the returned state. Call before loading the code under test.
 */
export function installStubs() {
  const state = makeState();
  globalThis[KEY] = makeStubs(state);
  if (!hooked) {
    hooked = true;
    const modules = Object.fromEntries(
      Object.entries(EXPORTS).map(([name, names]) => {
        const source =
          `const stub = globalThis[${JSON.stringify(KEY)}][${JSON.stringify(name)}];\n` +
          names
            .map((n) => (n === "default" ? `export default stub.default;` : `export const ${n} = stub.${n};`))
            .join("\n");
        return [name, `data:text/javascript,${encodeURIComponent(source)}`];
      })
    );
    if (typeof Module.registerHooks === "function") {
      // Node >= 22.15: hooks that run in this thread.
      Module.registerHooks({
        resolve(specifier, context, nextResolve) {
          if (Object.hasOwn(modules, specifier)) return { url: modules[specifier], shortCircuit: true };
          return nextResolve(specifier, context);
        },
      });
    } else {
      const hooks =
        `const modules = ${JSON.stringify(modules)};\n` +
        `export async function resolve(specifier, context, nextResolve) {\n` +
        `  if (Object.hasOwn(modules, specifier)) return { url: modules[specifier], shortCircuit: true };\n` +
        `  return nextResolve(specifier, context);\n` +
        `}\n`;
      register(`data:text/javascript,${encodeURIComponent(hooks)}`);
    }

    const load = Module._load;
    Module._load = function (request, ...rest) {
      if (Object.hasOwn(EXPORTS, request)) return globalThis[KEY][request];
      return load.call(this, request, ...rest);
    };
  }
  return state;
}

/** Run fn with console.log silenced, so handler logging does not bury the report. */
export async function quietly(fn) {
  const log = console.log;
  console.log = () => {};
  try {
    return await fn();
  } finally {
    console.log = log;
  }
}
