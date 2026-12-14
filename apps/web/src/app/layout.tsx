import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "ProdVet | Security & Architecture Auditor",
  description:
    "Audit AI-built web applications for exposed secrets, broken auth/RBAC, and production readiness.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-slate-950 text-slate-100 antialiased">
        {children}
      </body>
    </html>
  );
}
