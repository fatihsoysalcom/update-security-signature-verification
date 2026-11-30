import hashlib
import hmac
import os

# --- Signer Side (e.g., WordPress core developers preparing an update) ---

# A secret key known only to the signer and the trusted verifier.
# In a real "release signing" scenario, this would typically be a private key,
# and the verifier would use a corresponding public key. For this single-file
# stdlib demonstration, we use a symmetric key.
# For production, use a strong, randomly generated key and manage it securely.
SECRET_KEY = os.urandom(32) # 32 bytes for HMAC-SHA256

def sign_update(update_content: bytes, key: bytes) -> bytes:
    """Generates an HMAC signature for the update content."""
    # The article talks about "release signing" for integrity and authenticity.
    # Here, HMAC acts as a simplified "signature" using a shared secret.
    # It ensures that the update came from someone with the secret key
    # and that its content hasn't been altered.
    h = hmac.new(key, update_content, hashlib.sha256)
    return h.digest()

# Simulate an update package content (e.g., a manifest, a zip file hash, etc.)
update_package_content = b"This is the content of WordPress update version 6.5.3."

# The signer creates a signature for the update
update_signature = sign_update(update_package_content, SECRET_KEY)

print("--- Signer Side ---")
print(f"Original Update Content: {update_package_content.decode()}")
print(f"Generated Signature (hex): {update_signature.hex()}")
print("\n")

# --- Verifier Side (e.g., a secondary WordPress server receiving the update) ---

def verify_update(received_content: bytes, received_signature: bytes, key: bytes) -> bool:
    """Verifies the HMAC signature of the received update content."""
    # The verifier (secondary server) recalculates the signature using its
    # trusted secret key and compares it to the received signature.
    # This is the core of "release signing" verification: ensuring the update's
    # authenticity and integrity before deployment, crucial for recovering a
    # secondary server if the primary update source is compromised or fails.
    expected_signature = hmac.new(key, received_content, hashlib.sha256).digest()
    
    # Use hmac.compare_digest to prevent timing attacks
    return hmac.compare_digest(expected_signature, received_signature)

print("--- Verifier Side (Secondary Server) ---")

# Scenario 1: Successful verification (update is authentic and untampered)
print("Scenario 1: Verifying an authentic and untampered update...")
is_valid_1 = verify_update(update_package_content, update_signature, SECRET_KEY)
if is_valid_1:
    print("✅ Update signature is VALID. Content is authentic and untampered. Proceed with update.")
else:
    print("❌ Update signature is INVALID. DO NOT apply update.")

print("-" * 40)

# Scenario 2: Failed verification (update content has been tampered with)
print("Scenario 2: Verifying a tampered update...")
tampered_content = b"This is the content of WordPress update version 6.5.3. MALICIOUS CODE INJECTED!"
# The signature is still the original one, which won't match the tampered content
is_valid_2 = verify_update(tampered_content, update_signature, SECRET_KEY)
if is_valid_2:
    print("✅ Update signature is VALID. (ERROR: This should not happen for tampered content)")
else:
    # This demonstrates how "release signing" protects against malicious modifications.
    print("❌ Update signature is INVALID. Content has been tampered with! DO NOT apply update.")

print("-" * 40)

# Scenario 3: Failed verification (incorrect signature, e.g., from a different source)
print("Scenario 3: Verifying with an incorrect signature...")
# Simulate a different, invalid signature
incorrect_signature = os.urandom(32) # Random bytes, not matching the content
is_valid_3 = verify_update(update_package_content, incorrect_signature, SECRET_KEY)
if is_valid_3:
    print("✅ Update signature is VALID. (ERROR: This should not happen for incorrect signature)")
else:
    # This demonstrates protection against updates signed by an untrusted entity.
    print("❌ Update signature is INVALID. Signature does not match. DO NOT apply update.")
