import type { Metadata } from 'next';
import { IBM_Plex_Sans_Arabic, JetBrains_Mono, Space_Grotesk } from 'next/font/google';
import './tokens.css';
import './globals.css';
import './workspace.css';
import './auth.css';

const spaceGrotesk = Space_Grotesk({
  subsets: ['latin'],
  weight: ['400', '500', '600', '700'],
  variable: '--font-display',
  display: 'swap',
});

const ibmPlexArabic = IBM_Plex_Sans_Arabic({
  subsets: ['arabic'],
  weight: ['400', '500', '600', '700'],
  variable: '--font-arabic',
  display: 'swap',
});

const jetBrainsMono = JetBrains_Mono({
  subsets: ['latin'],
  weight: ['400', '500', '600'],
  variable: '--font-mono',
  display: 'swap',
});

export const metadata: Metadata = {
  title: 'Kestrel — Application Security Bench',
  description:
    'Evidence-backed web and repository security audits with CWE/OWASP mapping, OSV + EPSS intelligence, scan regression diffs, and targeted remediation prompts.',
};

const PRE_HYDRATION_SCRIPT = `try{
  var t=localStorage.getItem('aegis-theme');
  document.documentElement.dataset.theme=t==='dark'||t==='light'?t:matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light';
  var l=localStorage.getItem('aegis-lang');
  if(l==='ar'||l==='en'){
    document.documentElement.lang=l;
    document.documentElement.dir=l==='ar'?'rtl':'ltr';
  }
}catch(e){
  document.documentElement.dataset.theme='light';
}`;

export default function Layout({ children }: { children: React.ReactNode }) {
  return (
    <html
      lang="en"
      dir="ltr"
      className={`${spaceGrotesk.variable} ${ibmPlexArabic.variable} ${jetBrainsMono.variable}`}
      suppressHydrationWarning
    >
      <head>
        <script dangerouslySetInnerHTML={{ __html: PRE_HYDRATION_SCRIPT }} />
      </head>
      <body>{children}</body>
    </html>
  );
}
