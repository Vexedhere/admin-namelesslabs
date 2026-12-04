import type { Metadata } from "next";
import "./globals.css";
export const metadata: Metadata = {
  title: "Nameless Labs · Admin Console",
  description: "Private Nameless Labs operations workspace.",
  robots: { index: false, follow: false },
};
export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en"><body>{children}</body></html>;
}
