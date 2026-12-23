# Next.js

[`SignupForm.tsx`](SignupForm.tsx) is a client component (`'use client'`)
for a Next.js app with the App Router. It uses the browser collector,
`@signalgate/oss-browser`, to seal a fresh envelope for each call and posts
the envelopes with the form to the app's own route, whose server code calls
SignalGate Open Source with the Node client. The browser never calls the
data plane itself, and the API key stays on the server.

This directory is not an app: copy the component into yours. It is
type-checked in this repository (`make check-examples`), not built.

## Install

```sh
npm install @signalgate/oss-browser @signalgate/oss-node
```

To use a change that no release holds yet, build both packages from a
checkout of this repository and install copies of them from their
directories instead (`--install-links`: Next.js's bundler does not resolve a
package linked from outside the app):

```sh
(cd collector/browser && npm ci && npm run build)
(cd clients/node && npm ci && npm run build)
npm install --install-links /path/to/signalgate/collector/browser /path/to/signalgate/clients/node
```

## The page

Render the form from a server component, [`page.tsx`](page.tsx), with your
tenant's collector config (`sgc1_...`, printed by
`signalgate admin collector-config`). The config is public: it holds a
public key and the tenant's collector id.

```tsx
// app/signup/page.tsx
import { Suspense } from 'react';
import { connection } from 'next/server';
import SignupForm from './SignupForm';

// The form is rendered per request: connection() (next/server, Next.js 15
// and later) waits for one, inside <Suspense>, which next build requires
// with cacheComponents on. So the config is read when the app runs, while
// the page around the form may be prerendered. A static page would read the
// config once, at `next build`, and keep that value.
async function Form() {
  await connection();
  return <SignupForm config={process.env.SIGNALGATE_COLLECTOR_CONFIG ?? ''} />;
}

export default function Page() {
  return (
    <Suspense>
      <Form />
    </Suspense>
  );
}
```

## The route

The route is [`route.ts`](route.ts):

```ts
// app/api/signup/route.ts
import { Client } from '@signalgate/oss-node';

// One client per server process, shared by every request. It is made on
// first use, so `next build`, which evaluates this module, needs neither
// the server's URL nor the API key.
let client: Client | undefined;
function sg(): Client {
  return (client ??= new Client({
    baseUrl: process.env.SIGNALGATE_OSS_URL ?? '',
    apiKey: process.env.SIGNALGATE_OSS_API_KEY ?? '',
  }));
}

export async function POST(request: Request): Promise<Response> {
  const form = await request.formData();
  const event = {
    userId: String(form.get('email')),
    ip: clientIp(request),
    method: 'signup',
    envelope: String(form.get('sg_envelope') ?? ''),
  };
  const verdict = await sg().check(event); // a rejection is a broken integration, never an allow
  if (verdict.isBlock()) {
    return new Response('refused', { status: 403 });
  }
  await createAccount(form);
  sg().log({ ...event, envelope: String(form.get('sg_envelope_done') ?? '') });
  return new Response(null, { status: 201 });
}

// The client's address: the last X-Forwarded-For entry, the one your proxy
// appends. Take the client's IP address from your framework's trusted-proxy
// setting, never from a header your proxy does not set: with no proxy in
// front, a client can send any X-Forwarded-For, and behind two proxies the
// address you want is the second to last.
function clientIp(request: Request): string {
  const forwarded = request.headers.get('x-forwarded-for') ?? '';
  return forwarded.split(',').pop()?.trim() ?? '';
}

async function createAccount(form: FormData): Promise<void> {
  // your signup: create the account from the form
}
```

The route runs in the Node.js runtime (the default for route handlers),
which the Node client needs.

## Notes

- The collector needs a secure context: `https`, or `http://localhost` in
  development. Elsewhere `collect()` rejects with a `SignalGateOSSError`,
  and the form is sent without envelopes (the check still answers, with
  `envelope_error` `ENVELOPE_MISSING`). An empty or malformed config
  (`CollectorConfigError`) is caught the same way: the form goes without
  envelopes, and the check answers with `ENVELOPE_MISSING`.
- The component makes the collector on first use, in the browser, so it
  never runs during server rendering.
- Instead of the npm package, a page can load the collector script that
  the server serves: `signalgate admin collector-config` prints its script
  tag, with its Subresource Integrity hash. The script defines
  `SignalGateOSS.createCollector`.
