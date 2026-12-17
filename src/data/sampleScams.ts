import type { SamplePreset } from '../types/scanner';

export const SAMPLE_SCAMS: SamplePreset[] = [
  {
    id: 'fake-bank-sms',
    label: 'Fake Bank SMS',
    category: 'Banking Impersonation',
    mode: 'text',
    url: '',
    message:
      'SAMPATH BANK ALERT: Your Vishwa online banking account has been suspended due to incomplete KYC. Verify within 2 hours to prevent permanent lock: http://sampath-bank-verify.xyz/kyc-update',
    tone: 'danger',
  },
  {
    id: 'fake-delivery-link',
    label: 'Fake Delivery Link',
    category: 'Courier & Customs Scam',
    mode: 'url',
    url: 'https://slpost-customs-fee.top/track?id=LK98421',
    message: '',
    tone: 'warn',
  },
  {
    id: 'safe-official-link',
    label: 'Safe Official Link',
    category: 'Verified Official Domain',
    mode: 'url',
    url: 'https://www.boc.lk/personal-banking/digital-banking',
    message: '',
    tone: 'safe',
  },
];
