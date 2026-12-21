export default function Crypto() {
  return (
    <div className="grid animate-fade-up gap-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[20px] font-semibold tracking-tight text-ink">Crypto — Spécification KEM</h1>
          <p className="mt-0.5 text-[13px] text-ink-2">Référence mathématique du mécanisme d'encapsulation de clés Aetherium</p>
        </div>
        <a className="btn btn-sm" href="/kem-spec.html" target="_blank" rel="noreferrer">
          Ouvrir en plein écran ↗
        </a>
      </div>
      <section className="card overflow-hidden">
        <iframe
          src="/kem-spec.html"
          title="Spécification KEM Aetherium"
          className="h-[78dvh] w-full border-0 bg-white"
        />
      </section>
    </div>
  )
}
