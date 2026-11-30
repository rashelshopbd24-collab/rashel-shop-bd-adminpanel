const { onCall, HttpsError } = require('firebase-functions/v2/https');
const { initializeApp } = require('firebase-admin/app');
const { getAuth } = require('firebase-admin/auth');
const { getFirestore, FieldValue } = require('firebase-admin/firestore');

initializeApp();
const auth = getAuth();
const db = getFirestore();

async function requireAdmin(request) {
  if (!request.auth) throw new HttpsError('unauthenticated', 'Please sign in as an administrator.');
  const snap = await db.collection('admins').doc(request.auth.uid).get();
  if (!snap.exists || snap.data().active !== true) {
    throw new HttpsError('permission-denied', 'Administrator access is not active.');
  }
}

exports.adminSetUserDisabled = onCall({ region: 'us-central1' }, async (request) => {
  await requireAdmin(request);
  const uid = String(request.data?.uid || '').trim();
  const disabled = request.data?.disabled;
  if (!uid || uid === request.auth.uid || typeof disabled !== 'boolean') {
    throw new HttpsError('invalid-argument', 'A valid customer UID and disabled value are required.');
  }
  try {
    await auth.updateUser(uid, { disabled });
    await db.collection('users').doc(uid).set({
      disabled,
      disabledAt: disabled ? FieldValue.serverTimestamp() : null,
      updatedAt: FieldValue.serverTimestamp()
    }, { merge: true });
    return { success: true, uid, disabled };
  } catch (error) {
    if (error.code === 'auth/user-not-found') throw new HttpsError('not-found', 'Firebase Authentication user was not found.');
    throw new HttpsError('internal', error.message || 'Could not update the customer account.');
  }
});

exports.adminDeleteUser = onCall({ region: 'us-central1' }, async (request) => {
  await requireAdmin(request);
  const uid = String(request.data?.uid || '').trim();
  if (!uid || uid === request.auth.uid) {
    throw new HttpsError('invalid-argument', 'A valid customer UID is required.');
  }
  try {
    // Remove the Firebase Authentication account and customer-owned profile data.
    await auth.deleteUser(uid);
    await db.recursiveDelete(db.collection('chats').doc(uid));
    await db.recursiveDelete(db.collection('wishlists').doc(uid));
    await db.collection('users').doc(uid).delete();
    // Orders are intentionally retained as business records.
    return { success: true, uid };
  } catch (error) {
    if (error.code === 'auth/user-not-found') {
      // Clean up stale profile documents even if the Auth account was already removed.
      await db.recursiveDelete(db.collection('chats').doc(uid));
      await db.recursiveDelete(db.collection('wishlists').doc(uid));
      await db.collection('users').doc(uid).delete();
      return { success: true, uid };
    }
    throw new HttpsError('internal', error.message || 'Could not delete the customer account.');
  }
});
