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
