"use client";

/** Last resort: the layout itself failed, so nothing of the app (styles included) can be relied on. */
export default function GlobalError({ reset }) {
  return (
    <html lang="en">
      <body
        style={{
          margin: 0,
          minHeight: "100dvh",
          display: "grid",
          placeItems: "center",
          padding: 24,
          background: "#0b0b0c",
          color: "#f4f4f5",
          fontFamily: "system-ui, sans-serif",
        }}
      >
        <title>Something went wrong · Falsedoor</title>
        <main style={{ maxWidth: 420 }}>
          <h1 style={{ fontSize: 24, margin: "0 0 8px" }}>Falsedoor could not load</h1>
          <p style={{ margin: "0 0 20px", lineHeight: 1.5 }}>
            Your sensors keep recording and blocking. Try again; if it keeps happening, reload the
            page.
          </p>
          <button
            type="button"
            onClick={reset}
            style={{
              font: "inherit",
              padding: "8px 14px",
              borderRadius: 8,
              border: 0,
              background: "#f4f4f5",
              color: "#0b0b0c",
              cursor: "pointer",
            }}
          >
            Try again
          </button>
        </main>
      </body>
    </html>
  );
}
