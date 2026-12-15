import type { DetectionStatus, Language, RiskLevel, ScanReport, ScanType } from './types';

export interface AdminStrings {
  dashboardHeading: string;
  consoleTitle: string;
  authGateTitle: string;
  authGateDesc: string;
  adminRequired: string;
  signedInAs: string;
  administratorLabel: string;
  roleLabel: string;
  superAdminRole: string;
  logoutLabel: string;
  languageSwitcherLabel: string;
  languageOptionKm: string;
  languageOptionEn: string;
  apiReadiness: string;
  tabs: {
    overview: string;
    reports: string;
    users: string;
    apis: string;
    logs: string;
    settings: string;
  };
  refresh: string;
  testConnections: string;
  testingConnections: string;
  kpi: {
    totalUsers: string;
    totalScans: string;
    scans24h: string;
    highCritical: string;
  };
  byCategory: string;
  recentActivity: string;
  noScans: string;
  reportsTitle: string;
  searchReportsPlaceholder: string;
  allRiskLevels: string;
  allCategories: string;
  noMatchingReports: string;
  table: {
    scanId: string;
    type: string;
    target: string;
    status: string;
    score: string;
    date: string;
    username: string;
    email: string;
    language: string;
    action: string;
    service: string;
    reason: string;
    requests: string;
    errors: string;
    avgLatency: string;
    lastStatus: string;
  };
  userMgmt: {
    title: string;
    searchPlaceholder: string;
    allStatuses: string;
    noUsers: string;
    noMatchingUsers: string;
    primaryAdmin: string;
    suspend: string;
    activate: string;
    confirmTitle: string;
    confirmSuspendBody: string;
    confirmActivateBody: string;
    confirmButton: string;
    cancelButton: string;
    statusUpdatedSuccess: string;
  };
  apiMonitorTitle: string;
  logsTitle: string;
  noLogs: string;
  settings: {
    title: string;
    languageHeading: string;
    languageDesc: string;
    accountHeading: string;
    enginesHeading: string;
  };
  pagination: {
    showing: string;
    of: string;
    previous: string;
    next: string;
    page: string;
  };
  notifications: {
    probeSuccess: string;
    telemetryError: string;
    recordsError: string;
    probeError: string;
    userToggleError: string;
  };
}

export interface AuthUiStrings {
  loginTitle: string;
  registerTitle: string;
  loginTab: string;
  registerTab: string;
  fullNameLabel: string;
  fullNamePlaceholder: string;
  emailLabel: string;
  emailPlaceholder: string;
  passwordLabel: string;
  passwordPlaceholder: string;
  confirmPasswordLabel: string;
  confirmPasswordPlaceholder: string;
  submitLogin: string;
  submitRegister: string;
  switchToRegister: string;
  switchToLogin: string;
  closeModal: string;
  errNameRequired: string;
  errInvalidEmail: string;
  errPasswordLength: string;
  errPasswordMismatch: string;
}

export interface BilingualStrings {
  brandName: string;
  tagline: string;
  description: string;
  welcomeTitle: string;
  welcomePrompt: string;
  chooseEn: string;
  chooseKm: string;
  navBot: string;
  navHistory: string;
  navTips: string;
  navAbout: string;
  navAdmin: string;
  signInLabel: string;
  registerLabel: string;
  signingInLabel: string;
  registeringLabel: string;
  signOut: string;
  backToMainMenu: string;
  menuTitle: string;
  menuItems: {
    url: string;
    document: string;
    image: string;
    message: string;
    qr: string;
    history: string;
    tips: string;
    language: string;
    about: string;
  };
  commandsHint: string;
  scanningLabel: string;
  scanNow: string;
  urlPlaceholder: string;
  messagePlaceholder: string;
  qrPayloadPlaceholder: string;
  uploadPrompt: string;
  dragDropInstructionKm: string;
  dragDropInstructionEn: string;
  dropHereActive: string;
  chooseFileButton: string;
  removeFileLabel: string;
  fileTypeLabel: string;
  selectedFileLabel: string;
  scanningFileLabel: string;
  supportedDocTypes: string;
  supportedImgTypes: string;
  reportTitle: string;
  targetLabel: string;
  fileLabel: string;
  fileInfoLabel: string;
  originalFilenameLabel: string;
  internalFileIdLabel: string;
  fileSizeLabel: string;
  mimeTypeLabel: string;
  detectionStatusLabel: string;
  riskScoreLabel: string;
  riskLevelLabel: string;
  detectionResultsLabel: string;
  threatIntelLabel: string;
  evidenceLabel: string;
  scoreMathLabel: string;
  recommendationLabel: string;
  limitationsLabel: string;
  scanDateLabel: string;
  scanIdLabel: string;
  noThreatsYet: string;
  copyReport: string;
  downloadReport: string;
  copied: string;
  deleteScan: string;
  viewReport: string;
  actionsLabel: string;
  clearHistory: string;
  deleteUploadedDoc: string;
  docDeletedBadge: string;
  searchHistoryPlaceholder: string;
  signInToSync: string;
  languageUpdated: string;
  riskLevels: Record<RiskLevel, string>;
  detectionStatuses: Record<DetectionStatus, string>;
  scanTypeLabels: Record<ScanType, string>;
  apiStatuses: Record<'Available' | 'Unavailable' | 'Error' | 'Checking', string>;
  verdictLabels: Record<
    'malicious' | 'suspicious' | 'clean' | 'not_checked' | 'unavailable' | 'rate_limited' | 'error',
    string
  >;
  profileTitle: string;
  profileLabels: {
    name: string;
    email: string;
    status: string;
    cloudDb: string;
    closePanel: string;
    verifyEmailNotice: string;
    resendVerification: string;
    verificationSent: string;
    refreshVerification: string;
  };
  accountStatusActive: string;
  accountStatusSuspended: string;
  apiStatusSectionTitle: string;
  auth: AuthUiStrings;
  admin: AdminStrings;
  securityTips: Array<{ title: string; summary: string; action: string }>;
  aboutSections: Array<{ title: string; body: string }>;
}

export const TRANSLATIONS: Record<Language, BilingualStrings> = {
  en: {
    brandName: 'Ching Jang Detection',
    tagline: 'Detect Scams. Protect Your Digital World.',
    description: 'AI-Powered Scam, Fraud & Cybersecurity Detection System.',
    welcomeTitle: 'Welcome to Ching Jang Detection',
    welcomePrompt:
      'Choose your preferred language to start scanning suspicious URLs, documents, images, QR codes, and messages.',
    chooseEn: 'English',
    chooseKm: 'ភាសាខ្មែរ (Khmer)',
    navBot: 'Scanner',
    navHistory: 'Scan History',
    navTips: 'Security Tips',
    navAbout: 'About',
    navAdmin: 'Admin Console',
    signInLabel: 'Sign in',
    registerLabel: 'Register',
    signingInLabel: 'Signing in...',
    registeringLabel: 'Creating account...',
    signOut: 'Sign out',
    backToMainMenu: 'Back to Main Menu',
    menuTitle: 'Main Menu',
    menuItems: {
      url: 'Scan Website / URL',
      document: 'Scan Document',
      image: 'Scan Image',
      message: 'Scan Suspicious Message',
      qr: 'Scan QR Code',
      history: 'Scan History',
      tips: 'Security Tips',
      language: 'Language Settings',
      about: 'About Ching Jang Detection',
    },
    commandsHint: 'Slash commands: /start /help /scan /history /report /settings /language /about',
    scanningLabel: 'Inspecting target and querying threat intelligence...',
    scanNow: 'Run Security Scan',
    urlPlaceholder: 'Enter suspicious website or link (e.g., https://example-login.tk)',
    messagePlaceholder: 'Paste or forward a suspicious SMS, Telegram message, or email...',
    qrPayloadPlaceholder: 'Optional: paste decoded QR text/URL if scanning without an image...',
    uploadPrompt: 'Drag & drop or choose a file from your device (max 10 MB)',
    dragDropInstructionKm: 'អូស និងទម្លាក់ឯកសារនៅទីនេះ ឬចុចដើម្បីជ្រើសរើសឯកសារ',
    dragDropInstructionEn: 'Drag and drop a file here, or click to select a file',
    dropHereActive: 'Drop file here to select for scanning',
    chooseFileButton: 'Choose File',
    removeFileLabel: 'Remove selected file',
    fileTypeLabel: 'Type',
    selectedFileLabel: 'Selected file',
    scanningFileLabel: 'Analyzing file',
    supportedDocTypes: 'Supported: PDF, DOC, DOCX, TXT, JPG, JPEG, PNG (Max 10 MB)',
    supportedImgTypes: 'Supported: JPG, JPEG, PNG (Max 10 MB)',
    reportTitle: 'CHING JANG DETECTION — SCAN REPORT',
    targetLabel: 'Target',
    fileLabel: 'File',
    fileInfoLabel: 'File Information',
    originalFilenameLabel: 'Original Filename',
    internalFileIdLabel: 'Internal Safe ID',
    fileSizeLabel: 'Size',
    mimeTypeLabel: 'MIME Type',
    detectionStatusLabel: 'Detection Status',
    riskScoreLabel: 'Risk Score',
    riskLevelLabel: 'Risk Level',
    detectionResultsLabel: 'Detection Results & Analysis',
    threatIntelLabel: 'Threat Intelligence',
    evidenceLabel: 'Evidence',
    scoreMathLabel: 'Score Calculation',
    recommendationLabel: 'Security Recommendations',
    limitationsLabel: 'Scan Limitations',
    scanDateLabel: 'Scan Date',
    scanIdLabel: 'Scan ID',
    noThreatsYet: 'Submit a URL, document, image, QR code, or message to view a complete evidence-based scan report.',
    copyReport: 'Copy Report',
    downloadReport: 'Download Report',
    copied: 'Copied',
    deleteScan: 'Delete',
    viewReport: 'View',
    actionsLabel: 'Actions',
    clearHistory: 'Clear History',
    deleteUploadedDoc: 'Delete Uploaded Document',
    docDeletedBadge: 'Document purged',
    searchHistoryPlaceholder: 'Search scans by target, status, or ID...',
    signInToSync: 'Sign in with your email and password to persist and sync your scan history in the cloud.',
    languageUpdated: 'Language switched to English.',
    riskLevels: {
      LOW: 'LOW RISK',
      POTENTIALLY_SUSPICIOUS: 'POTENTIALLY SUSPICIOUS',
      MEDIUM: 'MEDIUM RISK',
      HIGH: 'HIGH RISK',
      CRITICAL: 'CRITICAL RISK',
      INCONCLUSIVE: 'INCONCLUSIVE',
    },
    detectionStatuses: {
      CONFIRMED_MALICIOUS: 'CONFIRMED MALICIOUS',
      SUSPICIOUS: 'SUSPICIOUS',
      NO_THREAT_DETECTED: 'NO THREAT DETECTED',
      UNKNOWN: 'UNKNOWN / UNABLE TO VERIFY',
      INCONCLUSIVE: 'INCONCLUSIVE',
    },
    scanTypeLabels: {
      url: 'Website / URL',
      document: 'Document',
      image: 'Image / OCR',
      message: 'Message',
      qr: 'QR Code',
    },
    apiStatuses: {
      Available: 'Available',
      Unavailable: 'Unavailable',
      Error: 'Error',
      Checking: 'Checking',
    },
    verdictLabels: {
      malicious: 'Malicious',
      suspicious: 'Suspicious',
      clean: 'Clean',
      not_checked: 'Unavailable',
      unavailable: 'Unavailable',
      rate_limited: 'Rate Limited',
      error: 'Error',
    },
    profileTitle: 'Account & Profile',
    profileLabels: {
      name: 'Name',
      email: 'Email',
      status: 'Status',
      cloudDb: 'Cloud Firestore',
      closePanel: 'Close profile panel',
      verifyEmailNotice: 'Please verify your email address to unlock cloud scan history. Check your inbox for the verification link.',
      resendVerification: 'Resend verification email',
      verificationSent: 'Verification email sent. Check your inbox.',
      refreshVerification: 'Refresh status',
    },
    accountStatusActive: 'Active',
    accountStatusSuspended: 'Suspended',
    apiStatusSectionTitle: 'Security API Status',
    auth: {
      loginTitle: 'Sign in to your account',
      registerTitle: 'Create an account',
      loginTab: 'Sign in',
      registerTab: 'Create account',
      fullNameLabel: 'Full name',
      fullNamePlaceholder: 'Enter your full name',
      emailLabel: 'Email address',
      emailPlaceholder: 'you@example.com',
      passwordLabel: 'Password',
      passwordPlaceholder: 'At least 6 characters',
      confirmPasswordLabel: 'Confirm password',
      confirmPasswordPlaceholder: 'Re-enter your password',
      submitLogin: 'Sign in',
      submitRegister: 'Create account',
      switchToRegister: 'Need an account? Create one',
      switchToLogin: 'Already have an account? Sign in',
      closeModal: 'Close authentication dialog',
      errNameRequired: 'Please enter your name.',
      errInvalidEmail: 'Please enter a valid email address.',
      errPasswordLength: 'Password must be at least 6 characters.',
      errPasswordMismatch: 'Passwords do not match.',
    },
    admin: {
      dashboardHeading: 'Dashboard',
      consoleTitle: 'Ching Jang Detection — Security Operations Console',
      authGateTitle: 'Administrator Security Console',
      authGateDesc:
        'Access to user records, global scan history, and system audit logs is restricted to verified administrators.',
      adminRequired: 'Administrator role is required.',
      signedInAs: 'Signed in as',
      administratorLabel: 'Administrator',
      roleLabel: 'Role',
      superAdminRole: 'Super Admin',
      logoutLabel: 'Logout',
      languageSwitcherLabel: 'ភាសា | Language',
      languageOptionKm: 'ខ្មែរ (Khmer)',
      languageOptionEn: 'English',
      apiReadiness: 'Security Engine Integration Status',
      tabs: {
        overview: 'Overview',
        reports: 'Reports',
        users: 'Users',
        apis: 'API Monitor',
        logs: 'System Logs',
        settings: 'Settings',
      },
      refresh: 'Refresh',
      testConnections: 'Test API Connections',
      testingConnections: 'Testing...',
      kpi: {
        totalUsers: 'Total Users',
        totalScans: 'Total Scans',
        scans24h: 'Scans (Last 24h)',
        highCritical: 'High / Critical Detections',
      },
      byCategory: 'Scans by Category',
      recentActivity: 'Recent Scan Activity',
      noScans: 'No scans recorded yet.',
      reportsTitle: 'Security Scan Reports',
      searchReportsPlaceholder: 'Search reports by target, ID, or status...',
      allRiskLevels: 'All risk levels',
      allCategories: 'All categories',
      noMatchingReports: 'No scan reports match the current filters.',
      table: {
        scanId: 'Scan ID',
        type: 'Category',
        target: 'Target',
        status: 'Status',
        score: 'Score',
        date: 'Date',
        username: 'Username',
        email: 'Email',
        language: 'Language',
        action: 'Action',
        service: 'Service',
        reason: 'Reason',
        requests: 'Requests',
        errors: 'Errors',
        avgLatency: 'Avg Latency',
        lastStatus: 'Last Status',
      },
      userMgmt: {
        title: 'User Management',
        searchPlaceholder: 'Search users by name or email...',
        allStatuses: 'All statuses',
        noUsers: 'No registered users in database yet.',
        noMatchingUsers: 'No users match your search.',
        primaryAdmin: 'Primary Admin',
        suspend: 'Suspend',
        activate: 'Activate',
        confirmTitle: 'Confirm Account Status Change',
        confirmSuspendBody:
          'Suspend this user account? Cloud scan writes and deletions will be blocked until reactivated.',
        confirmActivateBody:
          'Reactivate this user account so cloud scan storage is enabled again?',
        confirmButton: 'Confirm',
        cancelButton: 'Cancel',
        statusUpdatedSuccess: 'User account status updated successfully.',
      },
      apiMonitorTitle: 'Threat Intelligence & AI API Telemetry',
      logsTitle: 'System & Security Logs',
      noLogs: 'No system logs recorded yet.',
      settings: {
        title: 'Console Settings',
        languageHeading: 'Dashboard Language',
        languageDesc:
          'Choose the display language for the Admin Dashboard. Your selection is saved automatically.',
        accountHeading: 'Administrator Session',
        enginesHeading: 'Security Engines & Integrations',
      },
      pagination: {
        showing: 'Showing',
        of: 'of',
        previous: 'Previous',
        next: 'Next',
        page: 'Page',
      },
      notifications: {
        probeSuccess: 'API connectivity check completed.',
        telemetryError: 'Failed loading API telemetry.',
        recordsError: 'Failed loading admin records.',
        probeError: 'API connectivity probe failed.',
        userToggleError: 'Failed updating user status.',
      },
    },
    securityTips: [
      {
        title: 'Verify Banking & Payment Domains',
        summary: 'Phishing links often swap letters (e.g., paypa1 or aba-verify.xyz) or use free top-level domains.',
        action: 'Always type your bank URL manually or use the official mobile app before entering PINs or OTP codes.',
      },
      {
        title: 'Inspect Payment Receipts & Invoices',
        summary: 'Scammers alter transfer screenshots, dates, and reference numbers or add rogue QR codes to PDF invoices.',
        action: 'Confirm incoming transfers directly inside your official bank statement before releasing goods or money.',
      },
      {
        title: 'Check QR Destinations Before Paying',
        summary: 'Malicious QR codes can redirect you to credential harvesters or unauthorized merchant accounts.',
        action: 'Decode suspicious QR codes in Ching Jang Detection first and verify the merchant name and exact domain.',
      },
      {
        title: 'Beware of Urgent OTP or Job Deposit Requests',
        summary: 'Legitimate banks and employers never ask for your 6-digit OTP or require an upfront deposit to unlock earnings.',
        action: 'Treat any urgent threat of account suspension or guaranteed daily investment profit as high risk.',
      },
    ],
    aboutSections: [
      {
        title: 'Evidence-Based Detection Philosophy',
        body: 'Ching Jang Detection never fabricates threat intelligence or guesses certainty. It combines SSRF-hardened inspection, real threat intelligence lookups (VirusTotal, Google Safe Browsing, URLhaus, PhishTank), QR/OCR extraction, and Gemini AI analysis.',
      },
      {
        title: 'Privacy & File Safety',
        body: 'Uploaded files are validated by magic bytes, processed strictly in isolated memory without executing macros or scripts, and automatically discarded immediately after analysis. Original Unicode filenames are preserved separately from internal identifiers.',
      },
      {
        title: 'Telegram Bot & Web Console',
        body: 'Supports all 9 interactive Telegram menu workflows and slash commands (/start, /help, /scan, /history, /settings, /language, /about) alongside a live Administrator Security Operations Console.',
      },
    ],
  },
  km: {
    brandName: 'Ching Jang Detection',
    tagline: 'រកឃើញការបោកប្រាស់។ ការពារពិភពឌីជីថលរបស់អ្នក។',
    description: 'ប្រព័ន្ធ AI រកឃើញការបោកប្រាស់ ការក្លែងបន្លំ និងសន្តិសុខសាយប័រ។',
    welcomeTitle: 'សូមស្វាគមន៍មកកាន់ Ching Jang Detection',
    welcomePrompt:
      'សូមជ្រើសរើសភាសារបស់អ្នក ដើម្បីចាប់ផ្តើមស្កេនគេហទំព័រ ឯកសារ រូបភាព កូដ QR និងសារគួរឱ្យសង្ស័យ។',
    chooseEn: 'English',
    chooseKm: 'ភាសាខ្មែរ (Khmer)',
    navBot: 'ម៉ាស៊ីនស្កេន',
    navHistory: 'ប្រវត្តិស្កេន',
    navTips: 'គន្លឹះសុវត្ថិភាព',
    navAbout: 'អំពីកម្មវិធី',
    navAdmin: 'ផ្ទាំងគ្រប់គ្រង Admin',
    signInLabel: 'ចូលប្រើ',
    registerLabel: 'ចុះឈ្មោះ',
    signingInLabel: 'កំពុងចូលប្រើ...',
    registeringLabel: 'កំពុងបង្កើតគណនី...',
    signOut: 'ចាកចេញ',
    backToMainMenu: 'ត្រឡប់ទៅម៉ឺនុយដើម',
    menuTitle: 'ម៉ឺនុយដើម',
    menuItems: {
      url: 'ស្កេនគេហទំព័រ / URL',
      document: 'ស្កេនឯកសារ',
      image: 'ស្កេនរូបភាព',
      message: 'ស្កេនសារគួរឱ្យសង្ស័យ',
      qr: 'ស្កេនកូដ QR',
      history: 'ប្រវត្តិស្កេន',
      tips: 'គន្លឹះសុវត្ថិភាព',
      language: 'កំណត់ភាសា',
      about: 'អំពី Ching Jang Detection',
    },
    commandsHint: 'ពាក្យបញ្ជា៖ /start /help /scan /history /report /settings /language /about',
    scanningLabel: 'កំពុងត្រួតពិនិត្យគោលដៅ និងសាកសួរប្រព័ន្ធចារកម្មសុវត្ថិភាព...',
    scanNow: 'ចាប់ផ្តើមស្កេនសុវត្ថិភាព',
    urlPlaceholder: 'បញ្ចូលគេហទំព័រ ឬតំណភ្ជាប់គួរឱ្យសង្ស័យ (ឧ. https://example-login.tk)',
    messagePlaceholder: 'បិទភ្ជាប់សារ SMS, Telegram ឬអ៊ីមែលគួរឱ្យសង្ស័យ...',
    qrPayloadPlaceholder: 'ជម្រើស៖ បិទភ្ជាប់អត្ថបទ ឬ URL ពីកូដ QR ប្រសិនបើមិនផ្ទុករូបភាព...',
    uploadPrompt: 'អូស និងទម្លាក់ ឬជ្រើសរើសឯកសារពីឧបករណ៍របស់អ្នក (អតិបរមា 10 MB)',
    dragDropInstructionKm: 'អូស និងទម្លាក់ឯកសារនៅទីនេះ ឬចុចដើម្បីជ្រើសរើសឯកសារ',
    dragDropInstructionEn: 'អូស និងទម្លាក់ឯកសារនៅទីនេះ ឬចុចដើម្បីជ្រើសរើសឯកសារ',
    dropHereActive: 'ទម្លាក់ឯកសារនៅទីនេះ ដើម្បីជ្រើសរើសសម្រាប់ស្កេន',
    chooseFileButton: 'ជ្រើសរើសឯកសារ',
    removeFileLabel: 'ដកឯកសារដែលបានជ្រើសរើសចេញ',
    fileTypeLabel: 'ប្រភេទ',
    selectedFileLabel: 'ឯកសារដែលបានជ្រើសរើស',
    scanningFileLabel: 'កំពុងស្កេនឯកសារ',
    supportedDocTypes: 'គាំទ្រ៖ PDF, DOC, DOCX, TXT, JPG, JPEG, PNG (អតិបរមា 10 MB)',
    supportedImgTypes: 'គាំទ្រ៖ JPG, JPEG, PNG (អតិបរមា 10 MB)',
    reportTitle: 'CHING JANG DETECTION – របាយការណ៍ស្កេន',
    targetLabel: 'គោលដៅ',
    fileLabel: 'ឯកសារ',
    fileInfoLabel: 'ព័ត៌មានឯកសារ',
    originalFilenameLabel: 'ឈ្មោះឯកសារដើម',
    internalFileIdLabel: 'លេខសម្គាល់សុវត្ថិភាពផ្ទៃក្នុង',
    fileSizeLabel: 'ទំហំ',
    mimeTypeLabel: 'ប្រភេទ MIME',
    detectionStatusLabel: 'ស្ថានភាពរកឃើញ',
    riskScoreLabel: 'ពិន្ទុហានិភ័យ',
    riskLevelLabel: 'កម្រិតហានិភ័យ',
    detectionResultsLabel: 'លទ្ធផល និងការវិភាគ',
    threatIntelLabel: 'ចារកម្មគំរាមកំហែង',
    evidenceLabel: 'ភស្តុតាង',
    scoreMathLabel: 'ការគណនាពិន្ទុ',
    recommendationLabel: 'អនុសាសន៍សុវត្ថិភាព',
    limitationsLabel: 'ដែនកំណត់នៃការស្កេន',
    scanDateLabel: 'កាលបរិច្ឆេទស្កេន',
    scanIdLabel: 'លេខសម្គាល់ស្កេន',
    noThreatsYet: 'សូមដាក់បញ្ជូន URL ឯកសារ រូបភាព កូដ QR ឬសារ ដើម្បីមើលរបាយការណ៍វិភាគផ្អែកលើភស្តុតាង។',
    copyReport: 'ចម្លងរបាយការណ៍',
    downloadReport: 'ទាញយករបាយការណ៍',
    copied: 'បានចម្លង',
    deleteScan: 'លុប',
    viewReport: 'មើល',
    actionsLabel: 'សកម្មភាព',
    clearHistory: 'លុបប្រវត្តិទាំងអស់',
    deleteUploadedDoc: 'លុបឯកសារដែលបានផ្ទុក',
    docDeletedBadge: 'បានលុបឯកសារ',
    searchHistoryPlaceholder: 'ស្វែងរកតាមគោលដៅ ស្ថានភាព ឬលេខសម្គាល់...',
    signInToSync: 'សូមចូលប្រើដោយប្រើអ៊ីមែល និងពាក្យសម្ងាត់ ដើម្បីរក្សាទុក និងធ្វើសមកាលកម្មប្រវត្តិស្កេនរបស់អ្នក។',
    languageUpdated: 'បានប្តូរភាសាទៅជា ភាសាខ្មែរ។',
    riskLevels: {
      LOW: 'ហានិភ័យទាប',
      POTENTIALLY_SUSPICIOUS: 'អាចគួរឱ្យសង្ស័យ',
      MEDIUM: 'ហានិភ័យមធ្យម',
      HIGH: 'ហានិភ័យខ្ពស់',
      CRITICAL: 'ហានិភ័យធ្ងន់ធ្ងរ',
      INCONCLUSIVE: 'មិនអាចសន្និដ្ឋានបាន',
    },
    detectionStatuses: {
      CONFIRMED_MALICIOUS: 'បញ្ជាក់ថាមានគ្រោះថ្នាក់',
      SUSPICIOUS: 'គួរឱ្យសង្ស័យ',
      NO_THREAT_DETECTED: 'មិនទាន់រកឃើញការគំរាមកំហែង',
      UNKNOWN: 'មិនស្គាល់ / មិនអាចផ្ទៀងផ្ទាត់បាន',
      INCONCLUSIVE: 'មិនអាចសន្និដ្ឋានបាន',
    },
    scanTypeLabels: {
      url: 'គេហទំព័រ / URL',
      document: 'ឯកសារ',
      image: 'រូបភាព / OCR',
      message: 'សារ',
      qr: 'កូដ QR',
    },
    apiStatuses: {
      Available: 'អាចប្រើបាន',
      Unavailable: 'មិនអាចប្រើបាន',
      Error: 'កំហុស',
      Checking: 'កំពុងពិនិត្យ',
    },
    verdictLabels: {
      malicious: 'មានគ្រោះថ្នាក់',
      suspicious: 'គួរឱ្យសង្ស័យ',
      clean: 'ស្អាត',
      not_checked: 'មិនអាចប្រើបាន',
      unavailable: 'មិនអាចប្រើបាន',
      rate_limited: 'លើសកម្រិតសំណើ',
      error: 'កំហុស',
    },
    profileTitle: 'គណនី និងប្រវត្តិរូប',
    profileLabels: {
      name: 'ឈ្មោះ',
      email: 'អ៊ីមែល',
      status: 'ស្ថានភាព',
      cloudDb: 'មូលដ្ឋានទិន្នន័យ Cloud',
      closePanel: 'បិទផ្ទាំងប្រវត្តិរូប',
      verifyEmailNotice: 'សូមផ្ទៀងផ្ទាត់អាសយដ្ឋានអ៊ីមែលរបស់អ្នក ដើម្បីបើកប្រើប្រវត្តិស្កេនលើ Cloud។ សូមពិនិត្យប្រអប់សាររបស់អ្នក។',
      resendVerification: 'ផ្ញើអ៊ីមែលផ្ទៀងផ្ទាត់ម្តងទៀត',
      verificationSent: 'បានផ្ញើអ៊ីមែលផ្ទៀងផ្ទាត់រួចរាល់។ សូមពិនិត្យប្រអប់សារ។',
      refreshVerification: 'ផ្ទៀងផ្ទាត់ស្ថានភាពឡើងវិញ',
    },
    accountStatusActive: 'សកម្ម',
    accountStatusSuspended: 'ត្រូវបានផ្អាក',
    apiStatusSectionTitle: 'ស្ថានភាព API សន្តិសុខ',
    auth: {
      loginTitle: 'ចូលប្រើគណនីរបស់អ្នក',
      registerTitle: 'បង្កើតគណនីថ្មី',
      loginTab: 'ចូលប្រើ',
      registerTab: 'ចុះឈ្មោះ',
      fullNameLabel: 'ឈ្មោះពេញ',
      fullNamePlaceholder: 'បញ្ចូលឈ្មោះរបស់អ្នក',
      emailLabel: 'អាសយដ្ឋានអ៊ីមែល',
      emailPlaceholder: 'you@example.com',
      passwordLabel: 'ពាក្យសម្ងាត់',
      passwordPlaceholder: 'យ៉ាងហោចណាស់ ៦ តួអក្សរ',
      confirmPasswordLabel: 'បញ្ជាក់ពាក្យសម្ងាត់',
      confirmPasswordPlaceholder: 'បញ្ចូលពាក្យសម្ងាត់ម្តងទៀត',
      submitLogin: 'ចូលប្រើ',
      submitRegister: 'បង្កើតគណនី',
      switchToRegister: 'មិនទាន់មានគណនី? បង្កើតគណនីថ្មី',
      switchToLogin: 'មានគណនីរួចហើយ? ចូលប្រើ',
      closeModal: 'បិទផ្ទាំងចូលប្រើ',
      errNameRequired: 'សូមបញ្ចូលឈ្មោះរបស់អ្នក។',
      errInvalidEmail: 'សូមបញ្ចូលអាសយដ្ឋានអ៊ីមែលឱ្យបានត្រឹមត្រូវ។',
      errPasswordLength: 'ពាក្យសម្ងាត់ត្រូវមានយ៉ាងហោចណាស់ ៦ តួអក្សរ។',
      errPasswordMismatch: 'ពាក្យសម្ងាត់ទាំងពីរមិនដូចគ្នាទេ។',
    },
    admin: {
      dashboardHeading: 'ផ្ទាំងគ្រប់គ្រង',
      consoleTitle: 'ផ្ទាំងគ្រប់គ្រងសន្តិសុខ Ching Jang Detection',
      authGateTitle: 'ផ្ទាំងគ្រប់គ្រងសន្តិសុខសម្រាប់ Admin',
      authGateDesc:
        'ការចូលមើលទិន្នន័យអ្នកប្រើប្រាស់ ប្រវត្តិស្កេនសរុប និងកំណត់ហេតុប្រព័ន្ធត្រូវបានកំណត់សម្រាប់អ្នកគ្រប់គ្រងដែលបានផ្ទៀងផ្ទាត់ប៉ុណ្ណោះ។',
      adminRequired: 'ទាមទារសិទ្ធិអ្នកគ្រប់គ្រង (Administrator)។',
      signedInAs: 'បានចូលប្រើជា',
      administratorLabel: 'អ្នកគ្រប់គ្រង',
      roleLabel: 'តួនាទី',
      superAdminRole: 'អ្នកគ្រប់គ្រងជាន់ខ្ពស់',
      logoutLabel: 'ចាកចេញ',
      languageSwitcherLabel: 'ភាសា | Language',
      languageOptionKm: 'ខ្មែរ (Khmer)',
      languageOptionEn: 'English',
      apiReadiness: 'ស្ថានភាពប្រព័ន្ធវិភាគសន្តិសុខ',
      tabs: {
        overview: 'ទិដ្ឋភាពទូទៅ',
        reports: 'របាយការណ៍',
        users: 'អ្នកប្រើប្រាស់',
        apis: 'តាមដាន API',
        logs: 'កំណត់ហេតុប្រព័ន្ធ',
        settings: 'ការកំណត់',
      },
      refresh: 'ផ្ទុកឡើងវិញ',
      testConnections: 'សាកល្បងការតភ្ជាប់ API',
      testingConnections: 'កំពុងសាកល្បង...',
      kpi: {
        totalUsers: 'ចំនួនអ្នកប្រើប្រាស់សរុប',
        totalScans: 'ការស្កេនសរុប',
        scans24h: 'ការស្កេន (២៤ ម៉ោងចុងក្រោយ)',
        highCritical: 'ការរកឃើញហានិភ័យខ្ពស់ / ធ្ងន់ធ្ងរ',
      },
      byCategory: 'ការស្កេនតាមប្រភេទ',
      recentActivity: 'សកម្មភាពស្កេនថ្មីៗ',
      noScans: 'មិនទាន់មានកំណត់ត្រាស្កេននៅឡើយទេ។',
      reportsTitle: 'របាយការណ៍ស្កេនសន្តិសុខ',
      searchReportsPlaceholder: 'ស្វែងរករបាយការណ៍តាមគោលដៅ លេខសម្គាល់ ឬស្ថានភាព...',
      allRiskLevels: 'កម្រិតហានិភ័យទាំងអស់',
      allCategories: 'គ្រប់ប្រភេទ',
      noMatchingReports: 'មិនមានរបាយការណ៍ស្កេនត្រូវនឹងតម្រងទេ។',
      table: {
        scanId: 'លេខសម្គាល់ស្កេន',
        type: 'ប្រភេទ',
        target: 'គោលដៅ',
        status: 'ស្ថានភាព',
        score: 'ពិន្ទុ',
        date: 'កាលបរិច្ឆេទ',
        username: 'ឈ្មោះអ្នកប្រើ',
        email: 'អ៊ីមែល',
        language: 'ភាសា',
        action: 'សកម្មភាព',
        service: 'សេវាកម្ម',
        reason: 'មូលហេតុ',
        requests: 'សំណើ',
        errors: 'កំហុស',
        avgLatency: 'ភាពយឺតជាមធ្យម',
        lastStatus: 'ស្ថានភាពចុងក្រោយ',
      },
      userMgmt: {
        title: 'ការគ្រប់គ្រងអ្នកប្រើប្រាស់',
        searchPlaceholder: 'ស្វែងរកអ្នកប្រើប្រាស់តាមឈ្មោះ ឬអ៊ីមែល...',
        allStatuses: 'គ្រប់ស្ថានភាព',
        noUsers: 'មិនទាន់មានអ្នកប្រើប្រាស់ចុះឈ្មោះក្នុងមូលដ្ឋានទិន្នន័យនៅឡើយទេ។',
        noMatchingUsers: 'មិនមានអ្នកប្រើប្រាស់ត្រូវនឹងការស្វែងរកទេ។',
        primaryAdmin: 'អ្នកគ្រប់គ្រងចម្បង',
        suspend: 'ផ្អាក',
        activate: 'ដំណើរការឡើងវិញ',
        confirmTitle: 'បញ្ជាក់ការផ្លាស់ប្តូរស្ថានភាពគណនី',
        confirmSuspendBody:
          'តើអ្នកប្រាកដថាចង់ផ្អាកគណនីអ្នកប្រើប្រាស់នេះមែនទេ? ការរក្សាទុក និងការលុបលើ Cloud នឹងត្រូវបានបិទរហូតដល់ដំណើរការឡើងវិញ។',
        confirmActivateBody:
          'តើអ្នកចង់ដំណើរការគណនីអ្នកប្រើប្រាស់នេះឡើងវិញ ដើម្បីអនុញ្ញាតការរក្សាទុកលើ Cloud មែនទេ?',
        confirmButton: 'បញ្ជាក់',
        cancelButton: 'បោះបង់',
        statusUpdatedSuccess: 'បានធ្វើបច្ចុប្បន្នភាពស្ថានភាពគណនីអ្នកប្រើប្រាស់ដោយជោគជ័យ។',
      },
      apiMonitorTitle: 'ការតាមដានចារកម្មគំរាមកំហែង និង AI API',
      logsTitle: 'កំណត់ហេតុប្រព័ន្ធ និងសន្តិសុខ',
      noLogs: 'មិនទាន់មានកំណត់ហេតុប្រព័ន្ធនៅឡើយទេ។',
      settings: {
        title: 'ការកំណត់ផ្ទាំងគ្រប់គ្រង',
        languageHeading: 'ភាសាផ្ទាំងគ្រប់គ្រង',
        languageDesc:
          'ជ្រើសរើសភាសាបង្ហាញសម្រាប់ផ្ទាំងគ្រប់គ្រង Admin។ ការជ្រើសរើសរបស់អ្នកត្រូវបានរក្សាទុកដោយស្វ័យប្រវត្តិ។',
        accountHeading: 'សម័យប្រើប្រាស់អ្នកគ្រប់គ្រង',
        enginesHeading: 'ម៉ាស៊ីនវិភាគសន្តិសុខ និងការតភ្ជាប់',
      },
      pagination: {
        showing: 'បង្ហាញ',
        of: 'នៃ',
        previous: 'មុន',
        next: 'បន្ទាប់',
        page: 'ទំព័រ',
      },
      notifications: {
        probeSuccess: 'ការសាកល្បងការតភ្ជាប់ API បានបញ្ចប់។',
        telemetryError: 'បរាជ័យក្នុងការផ្ទុកទិន្នន័យ API។',
        recordsError: 'បរាជ័យក្នុងការផ្ទុកទិន្នន័យអ្នកគ្រប់គ្រង។',
        probeError: 'ការសាកល្បងការតភ្ជាប់ API បានបរាជ័យ។',
        userToggleError: 'បរាជ័យក្នុងការកែប្រែស្ថានភាពអ្នកប្រើប្រាស់។',
      },
    },
    securityTips: [
      {
        title: 'ផ្ទៀងផ្ទាត់ឈ្មោះដែនធនាគារ និងការទូទាត់',
        summary: 'តំណភ្ជាប់ Phishing តែងតែប្តូរតួអក្សរ (ឧ. paypa1 ឬ aba-verify.xyz) ឬប្រើដែនឥតគិតថ្លៃ។',
        action: 'សូមវាយបញ្ចូលអាសយដ្ឋានធនាគារដោយផ្ទាល់ ឬប្រើកម្មវិធីផ្លូវការ មុនពេលបញ្ចូល PIN ឬ OTP។',
      },
      {
        title: 'ត្រួតពិនិត្យបង្កាន់ដៃផ្ទេរប្រាក់ និងវិក្កយបត្រ',
        summary: 'ជនខិលខូចអាចកែសម្រួលរូបភាពផ្ទេរប្រាក់ កាលបរិច្ឆេទ ឬបន្ថែមកូដ QR ក្លែងក្លាយក្នុងឯកសារ PDF។',
        action: 'សូមពិនិត្យសមតុល្យក្នុងកម្មវិធីធនាគាររបស់អ្នកផ្ទាល់ មុនពេលប្រគល់ទំនិញ ឬផ្ទេរប្រាក់។',
      },
      {
        title: 'ពិនិត្យគោលដៅកូដ QR មុនពេលស្កេនទូទាត់',
        summary: 'កូដ QR គ្រោះថ្នាក់អាចនាំអ្នកទៅកាន់ទំព័រលួចព័ត៌មានសម្ងាត់ ឬគណនីក្លែងបន្លំ។',
        action: 'សូមស្កេនកូដ QR ជាមួយ Ching Jang Detection ជាមុន និងផ្ទៀងផ្ទាត់ឈ្មោះម្ចាស់គណនីឱ្យបានច្បាស់។',
      },
      {
        title: 'ប្រយ័ត្នសំណើសុំ OTP ឬប្រាក់កក់ការងារ',
        summary: 'ធនាគារ និងក្រុមហ៊ុនស្របច្បាប់មិនដែលសុំលេខកូដ OTP ឬតម្រូវឱ្យផ្ទេរប្រាក់មុនដើម្បីដកប្រាក់ឡើយ។',
        action: 'ចាត់ទុកសារគំរាមផ្អាកគណនីបន្ទាន់ ឬការវិនិយោគធានាចំណេញប្រចាំថ្ងៃ ជាសញ្ញាហានិភ័យខ្ពស់។',
      },
    ],
    aboutSections: [
      {
        title: 'គោលការណ៍វិភាគផ្អែកលើភស្តុតាង',
        body: 'Ching Jang Detection មិនដែលបង្កើតទិន្នន័យចារកម្មក្លែងក្លាយឡើយ។ ប្រព័ន្ធរួមបញ្ចូលការត្រួតពិនិត្យ SSRF សុវត្ថិភាព ប្រភពចារកម្មពិតប្រាកដ (VirusTotal, Google Safe Browsing, URLhaus, PhishTank) ការអាន QR/OCR និងការវិភាគ Gemini AI។',
      },
      {
        title: 'ឯកជនភាព និងសុវត្ថិភាពឯកសារ',
        body: 'ឯកសារដែលបានផ្ទុកត្រូវបានត្រួតពិនិត្យប្រភេទពិតប្រាកដ ដំណើរការក្នុងអង្គចងចាំដោយមិនដំណើរការ Macro ឬ Script និងត្រូវបានលុបចោលភ្លាមៗបន្ទាប់ពីវិភាគ។ ឈ្មោះឯកសារ Unicode ដើមត្រូវបានរក្សាទុកដាច់ដោយឡែកពីលេខសម្គាល់ផ្ទៃក្នុង។',
      },
      {
        title: 'Telegram Bot និងផ្ទាំងគ្រប់គ្រង',
        body: 'គាំទ្រម៉ឺនុយ Telegram ទាំង ៩ និងពាក្យបញ្ជា (/start, /help, /scan, /history, /settings, /language, /about) រួមជាមួយផ្ទាំងគ្រប់គ្រងសន្តិសុខសម្រាប់អ្នកគ្រប់គ្រង។',
      },
    ],
  },
};

export function formatTextReport(report: ScanReport, lang: Language): string {
  const t = TRANSLATIONS[lang];
  const isFileReport =
    report.scanType === 'document' ||
    report.scanType === 'image' ||
    (report.scanType === 'qr' && Boolean(report.fileInfo));
  const targetPrefix = isFileReport ? t.fileLabel : t.targetLabel;
  const separator = lang === 'km' ? '៖' : ':';

  const tiLines = report.threatIntel.map(
    (item) => `- ${item.source}: [${item.verdict.toUpperCase()}] ${item.details}`
  );
  const evLines = report.evidence.map(
    (e) => `- ${lang === 'km' ? e.descriptionKm : e.descriptionEn}`
  );

  return [
    `🛡️ ${t.reportTitle}`,
    '',
    `${targetPrefix}${separator} ${report.fileInfo?.originalFilename || report.target}`,
    `${t.detectionStatusLabel}${separator} ${t.detectionStatuses[report.detectionStatus]}`,
    `${t.riskScoreLabel}${separator} ${report.riskScore}/100`,
    `${t.riskLevelLabel}${separator} ${t.riskLevels[report.riskLevel]}`,
    ...(report.fileInfo
      ? [
          '',
          `${t.fileInfoLabel}${separator}`,
          `- ${t.originalFilenameLabel}${separator} ${report.fileInfo.originalFilename}`,
          `- ${t.internalFileIdLabel}${separator} ${report.fileInfo.internalFileId}`,
          `- ${t.fileSizeLabel}${separator} ${Math.max(1, Math.round(report.fileInfo.fileSizeBytes / 1024))} KB`,
          `- ${t.mimeTypeLabel}${separator} ${report.fileInfo.mimeType}`,
        ]
      : []),
    '',
    `${t.threatIntelLabel}${separator}`,
    ...(tiLines.length ? tiLines : [`- ${lang === 'km' ? 'មិនបានត្រួតពិនិត្យ' : 'Not Checked'}`]),
    '',
    `${t.evidenceLabel}${separator}`,
    ...(evLines.length
      ? evLines
      : [`- ${lang === 'km' ? 'គ្មានសញ្ញាហានិភ័យបន្ថែម' : 'No suspicious indicators observed.'}`]),
    '',
    `${t.scoreMathLabel}${separator} ${lang === 'km' ? report.scoreExplanationKm : report.scoreExplanationEn}`,
    '',
    `${t.recommendationLabel}${separator}`,
    lang === 'km' ? report.recommendationKm : report.recommendationEn,
    '',
    `${t.limitationsLabel}${separator}`,
    lang === 'km' ? report.limitationsKm : report.limitationsEn,
    '',
    `${t.scanDateLabel}${separator} ${new Date(report.scannedAt).toLocaleString()}`,
    `${t.scanIdLabel}${separator} ${report.scanId}`,
  ].join('\n');
}
