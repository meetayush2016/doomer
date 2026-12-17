import Scanner from "@/components/Scanner";

export default function Home() {
  return (
    <main className="mx-auto w-full max-w-3xl flex-1 px-5 py-12 sm:py-20">
      <header className="mb-10">
        <p className="text-sm font-semibold uppercase tracking-widest text-violet-400">Days Until Hacked</p>
        <h1 className="mt-2 text-4xl font-bold leading-tight sm:text-5xl">
          How long until an AI could break into your website?
        </h1>
        <p className="mt-4 text-lg text-zinc-400">
          Paste a link. We run a quick, passive check of the public surface (no attacks, about a dozen
          ordinary requests), score it, and let Claude explain what to fix first.
        </p>
      </header>
      <Scanner />
    </main>
  );
}
