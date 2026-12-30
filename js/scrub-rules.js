/**
 * CleanSheet v1.0 — Declarative Scrub Rules, Header Disambiguation & Validators
 * Pure ESM (zero fetch/network calls under strict connect-src 'none').
 */

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const k of Object.keys(value)) {
      deepFreeze(value[k]);
    }
  }
  return value;
}

export const SCRUB_RULES = deepFreeze({
  schemaVersion: '1.0.0',
  target: 'devineai.dev/cleansheet',
  actionSemantics: {
    redact: 'Replace full cell value (or matched substring in free-text cells) with deterministic token [REDACTED_<RULE>].',
    last4: 'Preserve only the final 4 digits and mask preceding digits (full mask *** if <= 4 chars).',
    strip_prefix: 'Strip leading formula-trigger chars and prepend a literal apostrophe.',
    neutralize: "Prefix cell string with literal apostrophe (') in CSV/TSV or flatten to scrubbed shared string in XLSX.",
    strip_part: 'Remove XML part from XLSX OPC archive and prune Content_Types / .rels.',
    keep: 'Detect and report in preview without modifying output unless toggled on.',
  },
  disambiguationGuards: {
    negativeNumericAllowlistPattern: '^(?:\\(\\s*\\$?\\s*\\d{1,3}(?:,\\d{3})*(?:\\.\\d+)?\\s*\\)|-\\s*\\$?\\s*\\d{1,3}(?:,\\d{3})*(?:\\.\\d+)?%?)$',
    scientificNotationPattern: '^\\d(?:\\.\\d+)?[Ee]\\+\\d{2}$',
    negativeHeaderAliases: {
      ssn: [
        'sku', 'product_sku', 'item_sku', 'part_number', 'part_no', 'item_code',
        'order_id', 'invoice_id', 'invoice_no', 'gl_account', 'gl_code', 'cost_center',
      ],
      account_number: [
        'gl_account', 'gl_code', 'gl_acct', 'chart_of_accounts', 'coa',
        'account_code', 'cost_center', 'invoice_id', 'order_id', 'sku', 'product_sku',
      ],
      dob: [
        'date', 'posting_date', 'invoice_date', 'trans_date', 'transaction_date',
        'pay_date', 'period_start', 'period_end', 'due_date', 'created_at', 'updated_at',
      ],
    },
    leadingZeroRecovery: {
      ssn: { requireHeaderMatch: true, minDigits: 7, targetDigits: 9, warningCode: 'LEADING_ZERO_STRIPPED_SSN' },
      routing_number: { requireHeaderMatch: true, minDigits: 8, targetDigits: 9, warningCode: 'LEADING_ZERO_STRIPPED_ABA' },
      home_address: { requireHeaderMatch: true, zipMinDigits: 4, zipTargetDigits: 5, warningCode: 'LEADING_ZERO_STRIPPED_ZIP' },
    },
  },
  rules: [
    {
      id: 'ssn',
      label: 'Social Security Number (SSN)',
      category: 'pii',
      defaultAction: 'redact',
      headerAliases: ['ssn', 'ss#', 'ss_no', 'soc_sec', 'social_security', 'social_security_number', 'employee_ssn', 'emp_ssn', 'tin', 'tax_id', 'taxpayer_id'],
      validator: 'ssn_bounds',
    },
    {
      id: 'ssn_split_columns',
      label: 'Split-Column SSN (3-Part)',
      category: 'header_heuristic',
      defaultAction: 'redact',
      headerAliases: ['ssn_1', 'ssn_2', 'ssn_3', 'ssn_part1', 'ssn_part2', 'ssn_part3', 'ssn_p1', 'ssn_p2', 'ssn_p3', 'ss_1', 'ss_2', 'ss_3', 'ssn_area', 'ssn_group', 'ssn_serial'],
      validator: 'ssn_bounds',
    },
    {
      id: 'ein',
      label: 'Employer ID Number (EIN)',
      category: 'pii',
      defaultAction: 'last4',
      headerAliases: ['ein', 'fein', 'fed_ein', 'federal_tax_id', 'employer_id', 'tax_id', 'tax_id_number', 'tin', 'business_tin'],
      validator: 'ein_prefix',
    },
    {
      id: 'routing_number',
      label: 'ABA Bank Routing Number',
      category: 'pii',
      defaultAction: 'redact',
      headerAliases: ['routing', 'routing_number', 'routing_no', 'routing_#', 'aba', 'aba_routing', 'aba_number', 'transit_number', 'bank_routing', 'dd_routing'],
      validator: 'aba_routing',
    },
    {
      id: 'account_number',
      label: 'Bank / Direct Deposit Account',
      category: 'pii',
      defaultAction: 'last4',
      headerAliases: ['account_number', 'acct_no', 'acct_#', 'bank_account', 'bank_acct', 'checking_account', 'savings_account', 'dd_account', 'direct_deposit_acct', 'deposit_account'],
      validator: null,
    },
    {
      id: 'payment_card',
      label: 'Payment / Corporate Card',
      category: 'pii',
      defaultAction: 'last4',
      headerAliases: ['card_number', 'credit_card', 'cc_number', 'cc_num', 'pan', 'corp_card', 'pcard'],
      validator: 'luhn',
    },
    {
      id: 'dob',
      label: 'Date of Birth (DOB)',
      category: 'pii',
      defaultAction: 'redact',
      headerAliases: ['dob', 'd_o_b', 'birth_date', 'birthdate', 'date_of_birth', 'emp_dob', 'employee_dob', 'birthday'],
      validator: null,
    },
    {
      id: 'email',
      label: 'Email Address',
      category: 'pii',
      defaultAction: 'redact',
      headerAliases: ['email', 'e_mail', 'email_address', 'work_email', 'personal_email', 'contact_email', 'emp_email'],
      validator: null,
    },
    {
      id: 'phone',
      label: 'Phone Number',
      category: 'pii',
      defaultAction: 'redact',
      headerAliases: ['phone', 'phone_number', 'phone_no', 'tel', 'telephone', 'mobile', 'cell', 'cell_phone', 'home_phone', 'work_phone', 'contact_phone'],
      validator: null,
    },
    {
      id: 'home_address',
      label: 'Home Address & Postal ZIP',
      category: 'header_heuristic',
      defaultAction: 'redact',
      headerAliases: ['address', 'home_address', 'street', 'street_address', 'address_1', 'address_2', 'addr1', 'addr2', 'mailing_address', 'residential_address', 'home_zip', 'zip', 'zip_code', 'postal_code'],
      validator: null,
    },
    {
      id: 'employee_name',
      label: 'Employee / Payee Full Name',
      category: 'header_heuristic',
      defaultAction: 'redact',
      headerAliases: ['employee_name', 'emp_name', 'full_name', 'first_name', 'last_name', 'middle_name', 'legal_name', 'payee_name', 'contractor_name', 'worker_name', 'staff_name'],
      validator: null,
    },
    {
      id: 'wages_bonus',
      label: 'Wages, Salary & Bonus',
      category: 'header_heuristic',
      defaultAction: 'keep',
      headerAliases: ['wages', 'gross_wages', 'net_pay', 'salary', 'base_salary', 'hourly_rate', 'pay_rate', 'bonus', 'commission', 'ytd_wages', 'total_comp', 'compensation'],
      validator: null,
    },
    {
      id: 'formula_injection',
      label: 'Formula-Injection Prefix',
      category: 'formula',
      defaultAction: 'neutralize',
      headerAliases: [],
      validator: null,
    },
    {
      id: 'formula_dde_function',
      label: 'High-Risk DDE / Exfil Formula',
      category: 'formula',
      defaultAction: 'strip_prefix',
      headerAliases: [],
      validator: null,
    },
    {
      id: 'xlsx_comments',
      label: 'XLSX Comments & Notes',
      category: 'xlsx_metadata',
      defaultAction: 'strip_part',
      headerAliases: [],
      validator: null,
    },
    {
      id: 'xlsx_doc_props',
      label: 'XLSX Author & App Metadata',
      category: 'xlsx_metadata',
      defaultAction: 'strip_part',
      headerAliases: [],
      validator: null,
    },
    {
      id: 'xlsx_shared_strings_orphan',
      label: 'XLSX Orphan sharedStrings PII',
      category: 'xlsx_metadata',
      defaultAction: 'strip_part',
      headerAliases: [],
      validator: null,
    },
    {
      id: 'xlsx_calc_chain',
      label: 'XLSX calcChain & Ghost Caches',
      category: 'xlsx_metadata',
      defaultAction: 'strip_part',
      headerAliases: [],
      validator: null,
    },
  ],
});

export const RULES_BY_ID = new Map(SCRUB_RULES.rules.map((r) => [r.id, r]));

export function normalizeHeader(raw) {
  return String(raw ?? '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9#]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

export const NEGATIVE_HEADER_SETS = new Map(
  Object.entries(SCRUB_RULES.disambiguationGuards.negativeHeaderAliases).map(([k, arr]) => [
    k,
    new Set(arr.map(normalizeHeader)),
  ])
);

export const HEADER_ALIAS_TO_RULE_IDS = new Map();
for (const rule of SCRUB_RULES.rules) {
  for (const alias of rule.headerAliases) {
    const key = normalizeHeader(alias);
    const list = HEADER_ALIAS_TO_RULE_IDS.get(key) || [];
    if (!list.includes(rule.id)) list.push(rule.id);
    HEADER_ALIAS_TO_RULE_IDS.set(key, list);
  }
}

export const REDACT_TOKEN_BY_RULE = new Map([
  ['ssn', '[REDACTED_SSN]'],
  ['ssn_split_columns', '[REDACTED_SSN]'],
  ['ein', '[REDACTED_EIN]'],
  ['routing_number', '[REDACTED_ROUTING]'],
  ['account_number', '[REDACTED_ACCOUNT]'],
  ['payment_card', '[REDACTED_CARD]'],
  ['dob', '[REDACTED_DOB]'],
  ['email', '[REDACTED_EMAIL]'],
  ['phone', '[REDACTED_PHONE]'],
  ['home_address', '[REDACTED_ADDRESS]'],
  ['employee_name', '[REDACTED_NAME]'],
  ['wages_bonus', '[REDACTED_WAGES]'],
]);

// --- Validated domain rules (adapted from CleanDrop rules-engine.js) ---

const VALID_EIN_PREFIXES = new Set([
  '01','02','03','04','05','06','10','11','12','13','14','15','16',
  '20','21','22','23','24','25','26','27','30','32','33','34','35','36','37','38','39',
  '40','41','42','43','44','45','46','47','48','50','51','52','53','54','55','56','57','58','59',
  '60','61','62','63','64','65','66','67','68','71','72','73','74','75','76','77',
  '80','81','82','83','84','85','86','87','88','90','91','92','93','94','95','98','99',
]);

export function validateSsnBounds(matchText) {
  const digits = String(matchText).replace(/\D/g, '');
  if (digits.length !== 9) return false;
  const area = parseInt(digits.slice(0, 3), 10);
  const group = parseInt(digits.slice(3, 5), 10);
  const serial = parseInt(digits.slice(5, 9), 10);
  if (area === 0 || area === 666 || area >= 900) return false;
  if (group === 0 || serial === 0) return false;
  return true;
}

export function validateItinBounds(matchText) {
  const digits = String(matchText).replace(/\D/g, '');
  if (digits.length !== 9) return false;
  const area = parseInt(digits.slice(0, 3), 10);
  const group = parseInt(digits.slice(3, 5), 10);
  const serial = parseInt(digits.slice(5, 9), 10);
  return area >= 900 && area <= 999 && group >= 50 && group <= 99 && serial > 0;
}

export function validateEinPrefix(matchText) {
  const digits = String(matchText).replace(/\D/g, '');
  if (digits.length !== 9) return false;
  return VALID_EIN_PREFIXES.has(digits.slice(0, 2));
}

export function validateAbaRouting(matchText) {
  const digits = String(matchText).replace(/\D/g, '');
  if (digits.length !== 9) return false;
  const d = [];
  for (let i = 0; i < 9; i += 1) d.push(digits.charCodeAt(i) - 48);
  const checksum =
    3 * (d[0] + d[3] + d[6]) +
    7 * (d[1] + d[4] + d[7]) +
    (d[2] + d[5] + d[8]);
  return checksum % 10 === 0;
}

export function validateLuhn(matchText) {
  const digits = String(matchText).replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = digits.charCodeAt(i) - 48;
    if (n < 0 || n > 9) return false;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

export function validateDobCalendar(raw) {
  const s = String(raw).trim();
  const maxYear = new Date().getUTCFullYear();
  let y = 0;
  let m = 0;
  let d = 0;

  let hit = /^(\d{4})[-/](\d{1,2})[-/](\d{1,2})$/.exec(s);
  if (hit) {
    y = Number(hit[1]);
    m = Number(hit[2]);
    d = Number(hit[3]);
  } else {
    hit = /^(\d{1,2})[-/](\d{1,2})[-/](\d{4})$/.exec(s);
    if (!hit) return false;
    m = Number(hit[1]);
    d = Number(hit[2]);
    y = Number(hit[3]);
  }
  if (y < 1900 || y > maxYear || m < 1 || m > 12 || d < 1 || d > 31) return false;
  const check = new Date(Date.UTC(y, m - 1, d));
  return check.getUTCFullYear() === y && check.getUTCMonth() === m - 1 && check.getUTCDate() === d;
}

export function getDefaultRuleActions() {
  const actions = {};
  for (const r of SCRUB_RULES.rules) {
    actions[r.id] = r.defaultAction;
  }
  return actions;
}
