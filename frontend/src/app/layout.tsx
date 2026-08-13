import type { Metadata } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import "./globals.css";

const geistSans = Geist({
  variable: "--font-geist-sans",
  subsets: ["latin"],
});

const geistMono = Geist_Mono({
  variable: "--font-geist-mono",
  subsets: ["latin"],
});

export const metadata: Metadata = {
  title: "CyberShield | Network Security Assessment Platform",
  description: "Enterprise network security assessment platform for service discovery, risk evaluation, and vulnerability management.",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className="dark h-full" suppressHydrationWarning>
      <body
        suppressHydrationWarning
        className={`${geistSans.variable} ${geistMono.variable} min-h-screen font-sans antialiased text-gray-100 bg-[#0B0F17] selection:bg-blue-600 selection:text-white`}
      >
        {children}
      </body>
    </html>
  );
}
