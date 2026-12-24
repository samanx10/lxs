import "./globals.css";
import "./falsedoor.css";
import { Geist, Geist_Mono } from "next/font/google";
import { ThemeProvider } from "next-themes";
import Shell from "../components/Shell";
import { DESCRIPTION, NAME, siteUrl, TITLE } from "../lib/site";

// Loaded explicitly so every machine renders the same face (agents/ui/tokens.md §1).
const sans = Geist({ subsets: ["latin"], variable: "--font-inter", display: "swap" });
const mono = Geist_Mono({ subsets: ["latin"], variable: "--font-jbmono", display: "swap" });

export const metadata = {
  ...(siteUrl() ? { metadataBase: new URL(siteUrl()) } : {}),
  title: { default: TITLE, template: `%s · ${NAME}` },
  description: DESCRIPTION,
  applicationName: NAME,
  openGraph: { type: "website", siteName: NAME, title: TITLE, description: DESCRIPTION },
  twitter: { card: "summary_large_image" },
};

export default function RootLayout({ children }) {
  return (
    <html lang="en" className={`${sans.variable} ${mono.variable}`} suppressHydrationWarning>
      <body>
        <ThemeProvider attribute="class" defaultTheme="dark" enableSystem disableTransitionOnChange>
          <Shell>{children}</Shell>
        </ThemeProvider>
      </body>
    </html>
  );
}
