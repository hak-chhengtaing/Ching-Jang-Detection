import { initializeApp } from 'firebase/app';
import {
  browserLocalPersistence,
  createUserWithEmailAndPassword,
  getAuth,
  sendEmailVerification,
  setPersistence,
  signInWithEmailAndPassword,
  signOut,
  updateProfile,
  type User,
  type UserCredential,
} from 'firebase/auth';
import { doc, getDocFromServer, getFirestore } from 'firebase/firestore';
import firebaseConfig from '../../firebase-applet-config.json';
import type { Language } from '../shared/types';

const app = initializeApp(firebaseConfig);
export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
export const auth = getAuth(app);

void setPersistence(auth, browserLocalPersistence).catch((err) => {
  console.error('Failed setting auth persistence:', err);
});

export const signInWithEmail = (email: string, password: string): Promise<UserCredential> =>
  signInWithEmailAndPassword(auth, email.trim(), password);

export const registerWithEmail = async (
  displayName: string,
  email: string,
  password: string
): Promise<UserCredential> => {
  const credential = await createUserWithEmailAndPassword(auth, email.trim(), password);
  const cleanName = displayName.trim();
  if (cleanName) {
    await updateProfile(credential.user, { displayName: cleanName.slice(0, 120) });
  }
  try {
    await sendEmailVerification(credential.user);
  } catch {
    // Non-fatal if verification email rate-limits; user can resend from banner
  }
  return credential;
};

export const resendVerificationEmail = (user: User): Promise<void> =>
  sendEmailVerification(user);

export const logOut = (): Promise<void> => signOut(auth);

export function formatFirebaseAuthError(error: unknown, language: Language): string {
  const code =
    typeof error === 'object' && error !== null && 'code' in error
      ? String((error as { code?: unknown }).code || '')
      : '';
  const isKm = language === 'km';
  const currentHost =
    typeof window !== 'undefined' && window.location?.hostname
      ? window.location.hostname
      : 'this domain';

  if (code === 'auth/unauthorized-domain') {
    return isKm
      ? `ដែន "${currentHost}" មិនទាន់ត្រូវបានអនុញ្ញាតក្នុង Firebase Authentication (Authorized Domains) ទេ។`
      : `Domain "${currentHost}" is not authorized in Firebase Authentication.`;
  }
  if (code === 'auth/operation-not-allowed') {
    return isKm
      ? 'ការចូលប្រើដោយអ៊ីមែល និងពាក្យសម្ងាត់ មិនទាន់ត្រូវបានបើកដំណើរការនៅក្នុង Firebase Console (Sign-in method) ទេ។'
      : 'Email/Password sign-in is not enabled in Firebase Authentication → Sign-in method.';
  }
  if (code === 'auth/email-already-in-use') {
    return isKm
      ? 'អ៊ីមែលនេះត្រូវបានចុះឈ្មោះរួចហើយ។ សូមចូលប្រើដោយប្រើគណនីរបស់អ្នក។'
      : 'An account already exists with this email address. Please sign in instead.';
  }
  if (code === 'auth/invalid-email') {
    return isKm
      ? 'ទម្រង់អ៊ីមែលមិនត្រឹមត្រូវទេ។ សូមពិនិត្យម្តងទៀត។'
      : 'Please enter a valid email address.';
  }
  if (code === 'auth/weak-password') {
    return isKm
      ? 'ពាក្យសម្ងាត់ខ្សោយពេក។ សូមប្រើយ៉ាងហោចណាស់ ៦ តួអក្សរ។'
      : 'Password is too weak. Please choose at least 6 characters.';
  }
  if (
    code === 'auth/user-not-found' ||
    code === 'auth/wrong-password' ||
    code === 'auth/invalid-credential'
  ) {
    return isKm
      ? 'អ៊ីមែល ឬពាក្យសម្ងាត់មិនត្រឹមត្រូវទេ។ សូមព្យាយាមម្តងទៀត។'
      : 'Invalid email or password. Please check your credentials and try again.';
  }
  if (code === 'auth/user-disabled') {
    return isKm
      ? 'គណនីនេះត្រូវបានបិទដំណើរការ។ សូមទាក់ទងអ្នកគ្រប់គ្រង។'
      : 'This user account has been disabled. Please contact an administrator.';
  }
  if (code === 'auth/network-request-failed') {
    return isKm
      ? 'បរាជ័យក្នុងការតភ្ជាប់បណ្តាញទៅ Firebase Auth។ សូមពិនិត្យអ៊ីនធឺណិតរបស់អ្នក។'
      : 'Network error communicating with Firebase Authentication.';
  }
  if (code === 'auth/user-token-expired' || code === 'auth/invalid-user-token') {
    return isKm
      ? 'សម័យចូលប្រើបានផុតកំណត់។ សូមចូលប្រើម្តងទៀត។'
      : 'Your session expired. Please sign in again.';
  }
  if (code === 'auth/too-many-requests') {
    return isKm
      ? 'សំណើច្រើនពេក។ សូមរង់ចាំបន្តិចមុនពេលព្យាយាមម្តងទៀត។'
      : 'Too many authentication attempts. Please wait before trying again.';
  }
  if (code === 'auth/internal-error') {
    return isKm
      ? 'មានបញ្ហាបច្ចេកទេសជាមួយសេវាផ្ទៀងផ្ទាត់អត្តសញ្ញាណ។ សូមព្យាយាមម្តងទៀត។'
      : 'Authentication encountered an internal error. Please try again.';
  }
  return error instanceof Error ? error.message : 'Authentication failed.';
}

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: Array<{
      providerId?: string | null;
      email?: string | null;
    }>;
  };
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null
): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo:
        auth.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) || [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

export type FirestoreHealthStatus = 'connected' | 'offline' | 'auth_required' | 'error';

export async function testFirestoreConnection(): Promise<FirestoreHealthStatus> {
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
    return 'connected';
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    if (msg.includes('the client is offline')) {
      return 'offline';
    }
    if (msg.includes('permission') || msg.includes('Missing or insufficient permissions')) {
      return 'auth_required';
    }
    return 'error';
  }
}
