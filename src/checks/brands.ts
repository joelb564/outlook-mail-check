export interface Brand {
  /** Lowercase name as it would appear in a domain label. */
  name: string;
  /** Registrable domains the brand really sends from. */
  domains: string[];
}

export const BRANDS: Brand[] = [
  { name: 'microsoft', domains: ['microsoft.com', 'office.com', 'outlook.com', 'live.com', 'sharepoint.com', 'microsoftonline.com', 'office365.com'] },
  { name: 'paypal', domains: ['paypal.com', 'paypal.co.uk'] },
  { name: 'amazon', domains: ['amazon.com', 'amazon.co.uk', 'amazonses.com'] },
  { name: 'apple', domains: ['apple.com', 'icloud.com'] },
  { name: 'google', domains: ['google.com', 'gmail.com', 'googlemail.com'] },
  { name: 'docusign', domains: ['docusign.com', 'docusign.net'] },
  { name: 'dropbox', domains: ['dropbox.com', 'dropboxmail.com'] },
  { name: 'linkedin', domains: ['linkedin.com'] },
  { name: 'netflix', domains: ['netflix.com'] },
  { name: 'dhl', domains: ['dhl.com'] },
  { name: 'fedex', domains: ['fedex.com'] },
  { name: 'royalmail', domains: ['royalmail.com'] },
  { name: 'hmrc', domains: ['hmrc.gov.uk'] },
];
