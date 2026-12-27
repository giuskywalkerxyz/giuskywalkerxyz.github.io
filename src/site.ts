// Central site / contact config. Change links here, not in pages.
import { useT, type Lang } from './i18n';
export const SITE = {
  name: 'Giulliano Amaral',
  handle: 'giuskywalker',
  title: 'Giulliano Amaral — Offensive Security',
  description:
    'Giulliano Amaral — penetration tester and offensive security researcher. Web, API, Active Directory and AI/LLM security assessments, plus writeups and research.',
  location: 'Rio de Janeiro, Brazil',
  email: 'giuskywalker@pm.me',
  // WhatsApp contact (digits only, country code first) for the wa.me link on About. Empty = hidden.
  whatsapp: '5521984397293',
  cnpj: '67.088.840/0001-29',
  // Web3Forms access key for the "Scope your pentest" form (inline submit, no mail client,
  // keeps the e-mail hidden). Public by design. Empty = fall back to mailto.
  web3formsKey: '41171f4c-00a5-40bf-befe-649dd80c316d',
  // Booking link (Cal.com / Calendly). Empty = "Book a call" falls back to an e-mail request.
  bookingUrl: 'https://cal.com/giullianoamaral',
  // Stripe Payment Link for the sealed-writeup subscription. Subscribers receive the
  // unlock password after checkout. Empty string hides the Subscribe button and leaves
  // only the password field (set while the Stripe account is pending approval).
  subscribeUrl: 'https://buy.stripe.com/eVq4gBfrsdoS5bv0aU2Nq00',
  // Shown on the Subscribe button. Keep in sync with the price in Stripe.
  subscribePrice: 'R$20',
};

export const SOCIALS = [
  { label: 'LinkedIn', href: 'https://www.linkedin.com/in/giulliano-amaral/' },
  { label: 'GitHub', href: 'https://github.com/giuskywalkerxyz' },
  { label: 'YouTube', href: 'https://www.youtube.com/@giullianoamaralsec' },
  { label: 'HackTheBox', href: 'https://app.hackthebox.com/users/768648' },
  { label: 'TryHackMe', href: 'https://tryhackme.com/p/giuskywalker' },
];

export const mailto = (subject: string, body = '') =>
  `mailto:${SITE.email}?subject=${encodeURIComponent(subject)}${body ? `&body=${encodeURIComponent(body)}` : ''}`;

export const bookingHref = (lang: Lang = 'en') => {
  const t = useT(lang);
  return SITE.bookingUrl || mailto(t('mail.call'), t('mail.callBody'));
};

// Fictional sample report (PDF in /public), linked from the home and services pages.
export const sampleReportHref = (lang: Lang = 'en') =>
  lang === 'pt' ? '/relatorio-pentest-exemplo.pdf' : '/sample-pentest-report.pdf';

// Resume PDFs in /public, offered on the About page. Built by ~/.scripts/resume; after a rebuild run
// `npm run resume` to refresh the PDFs and their .webp previews together.
export const RESUMES: Record<Lang, string> = {
  en: '/giulliano-amaral-resume.pdf',
  pt: '/giulliano-amaral-curriculo.pdf',
};
