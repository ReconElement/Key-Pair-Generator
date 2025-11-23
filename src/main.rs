use ed25519_dalek::VerifyingKey;
use ed25519_dalek::ed25519::signature::SignerMut;
use ed25519_dalek::pkcs8::spki::der::Encode;
use rand::rngs::OsRng;
use ed25519_dalek::SigningKey;
use ed25519_dalek::Signature;
use ed25519_dalek::Verifier;
// use pkcs8::EncodePrivateKey::to_pkcs8_pem;
#[tokio::main]
async fn main(){
    let mut csprng = OsRng;
    let mut signing_key = SigningKey::generate(&mut csprng);
    let message = b"Fly no more than 5,000 ft";
    let signature = signing_key.sign(message);
    // let encoded_private_key = signing_key.to_pkcs8_pem();
    println!("Signature: {}",signature);
    println!("Private key: {:#?}",signing_key.to_bytes());
    match signing_key.verify(message, &signature){
        Ok(())=>{
            println!("Verified")
        },
        Err(e)=>{
            println!("Not verified: {}", e);
        }
    }
    //now with public key 
    let verifying_key: VerifyingKey = signing_key.verifying_key();
    println!("Public key: {:#?}",verifying_key.to_bytes().to_ascii_lowercase());
    match verifying_key.verify(message, &signature){
        Ok(())=>{
            println!("Verified by the public key as well");
        }
        Err(e)=>{
            println!("Not verified by public key: {}",e)
        }
    }
}