import type { Metadata } from 'next';
import './globals.css';
import './workspace.css';
import './auth.css';

export const metadata: Metadata = {
  title: 'Aegis Audit — Application Security Workspace',
  description:
    'Evidence-backed web and repository security audits with CWE/OWASP mapping, OSV + EPSS intelligence, and bilingual remediation prompts.',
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
    <html lang="en" dir="ltr" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: PRE_HYDRATION_SCRIPT }} />
      </head>
      <body>{children}</body>
    </html>
  );
}
