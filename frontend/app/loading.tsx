export default function RootLoading() {
  return (
    <div role="status" aria-busy="true" className="flex min-h-dvh items-center justify-center px-4">
      <span className="sr-only">Loading…</span>
      <div className="w-full max-w-md space-y-3" aria-hidden="true">
        <div className="skeleton-block mx-auto h-10 w-10 rounded-[12px]" />
        <div className="skeleton-block mx-auto h-4 w-48" />
        <div className="skeleton-block h-3 w-full" />
        <div className="skeleton-block h-3 w-2/3 mx-auto" />
      </div>
    </div>
  );
}
