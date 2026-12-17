'use client';

// A signup form for a Next.js app (App Router) over the browser collector,
// @signalgate/oss-browser: on submit it seals two fresh envelopes (one for
// the check before the signup, one for the log after it) and posts them
// with the form to the app's own route, /api/signup, whose server code
// forwards them to SignalGate Open Source (README.md shows one). Render it
// from a server component with your tenant's public collector config, one
// rendered per request (page.tsx awaits connection() in it, inside
// <Suspense>), so the config is read when the app runs, not baked in at
// build:
//
//   <SignupForm config={process.env.SIGNALGATE_COLLECTOR_CONFIG ?? ''} />
import { useRef, useState, type FormEvent } from 'react';
import {
  createCollector,
  CollectorConfigError,
  SignalGateOSSError,
  type Collector,
} from '@signalgate/oss-browser';

export default function SignupForm({ config }: { config: string }) {
  // Made on first use, in the browser: the collector reads the page.
  const collector = useRef<Collector | null>(null);
  const warned = useRef(false);
  const [status, setStatus] = useState('');

  // A fresh envelope per call; "" when the collector cannot run (a page that
  // is neither https nor localhost, or an empty or malformed config), and the
  // request goes without one.
  async function envelope(): Promise<string> {
    try {
      collector.current ??= createCollector({ config });
      return await collector.current.collect();
    } catch (err) {
      if (err instanceof CollectorConfigError) {
        // Once: the config is the same on every submit.
        if (!warned.current) console.warn(`${err.message}; the form goes without envelopes`);
        warned.current = true;
        return '';
      }
      if (err instanceof SignalGateOSSError) return '';
      throw err;
    }
  }

  async function onSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    form.set('sg_envelope', await envelope());
    form.set('sg_envelope_done', await envelope());
    const res = await fetch('/api/signup', { method: 'POST', body: form });
    setStatus(res.ok ? 'Welcome.' : 'Signup refused.');
  }

  return (
    <form onSubmit={onSubmit}>
      <input name="email" type="email" required />
      <input name="password" type="password" required />
      <button type="submit">Sign up</button>
      <p role="status">{status}</p>
    </form>
  );
}
