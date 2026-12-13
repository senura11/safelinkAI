import type { SamplePreset } from '../types/scanner';

export const SAMPLE_SCAMS: SamplePreset[] = [
  {
    id: 'fake-bank-sms',
    label: 'Fake Bank SMS',
    category: 'Banking Impersonation',
    url: 'http://sampath-bank-verify.xyz/kyc-update',
    message:
      'SAMPATH BANK ALERT: Your Vishwa online banking account has been suspended due to incomplete KYC. Verify within 2 hours to prevent permanent lock: http://sampath-bank-verify.xyz/kyc-update',
    tone: 'danger',
  },
  {
    id: 'fake-delivery-link',
    label: 'Fake Delivery Link',
    category: 'Courier & Customs Scam',
    url: 'https://slpost-customs-fee.top/track?id=LK98421',
    message:
      'Sri Lanka Post: Your package LK98421 is held at Colombo Customs due to an unpaid clearance fee of LKR 450. Confirm your address & card details today: https://slpost-customs-fee.top/track?id=LK98421',
    tone: 'warn',
  },
  {
    id: 'safe-official-link',
    label: 'Safe Official Link',
    category: 'Verified Official Domain',
    url: 'https://www.boc.lk/personal-banking/digital-banking',
    message:
      'Bank of Ceylon: Learn about official digital banking features and security tips on our verified website https://www.boc.lk/personal-banking/digital-banking',
    tone: 'safe',
  },
];
