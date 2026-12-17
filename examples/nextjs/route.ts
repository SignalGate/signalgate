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
