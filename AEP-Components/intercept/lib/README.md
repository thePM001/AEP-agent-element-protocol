# AEP Intercept Proxy Helper

In-process JavaScript `Proxy` helper (`createInterceptProxy`) for attaching pre-call, post-call, denial and audit callbacks to an object in TypeScript or Node.js.

## API

```ts
import { createInterceptProxy, type InterceptHooks } from "./proxy.js";

const guarded = createInterceptProxy(target, {
  beforeCall(prop, args) {
    return prop !== "dangerousMethod";
  },
  onDenied(prop, args) {
    console.warn("blocked", String(prop), args.length);
  },
  audit(event) {
    // phase: "get" | "set" | "call" | "deny"
  },
});
```

## Behaviour

- `beforeCall(prop, args)`: returning `false` emits an `audit` `"deny"` event, invokes `onDenied` and throws an error without invoking the underlying method. Returning `true` or `undefined` permits the call.
- `afterCall(prop, args, result)`: runs after an allowed method returns.
- `audit(event)`: receives property read (`"get"`), write (`"set"`), method completion (`"call"`) and denial (`"deny"`) events.
- This module is a lightweight in-process object wrapper with zero external runtime dependencies. Network or MCP protocol proxying lives in dedicated CAW and MCP security components.

Part of the AEP 2.9 release line.
