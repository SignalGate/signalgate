// A minimal stand-in for the types of React and of Next.js's next/server,
// only so that make check-examples can type-check examples/nextjs without
// installing either: it declares what the example uses and nothing else.
// A real app uses @types/react and next.
declare module 'react' {
  export interface FormEvent<T = Element> {
    preventDefault(): void;
    readonly currentTarget: T;
  }
  export function useState<S>(initial: S): [S, (value: S) => void];
  export function useRef<T>(initial: T): { current: T };
  export function Suspense(props: { children?: unknown }): unknown;
}

declare module 'next/server' {
  export function connection(): Promise<void>;
}

declare namespace JSX {
  type Element = unknown;
  interface IntrinsicElements {
    [name: string]: Record<string, unknown>;
  }
}
