use anyhow::{anyhow, Context, Result};
use ark_bn254::{Bn254, Fr};
use ark_circom::{CircomBuilder, CircomConfig};
use ark_crypto_primitives::snark::SNARK;
use ark_groth16::{Groth16, ProvingKey};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_std::rand::thread_rng;
use clap::{Parser, Subcommand};
use colored::*;
use fastcrypto::error::{FastCryptoError, FastCryptoResult};
use fastcrypto::rsa::{Base64UrlUnpadded, Encoding};
use fastcrypto_zkp::bn254::poseidon::poseidon_merkle_tree;
use fastcrypto_zkp::bn254::utils::split_to_two_frs;
use fastcrypto_zkp::bn254::zk_login::Bn254Fr;
use fastcrypto_zkp::bn254::zk_login::ZkLoginInputs;
use fastcrypto_zkp::bn254::FieldElement;
use itertools::Itertools;
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering::{Equal, Greater, Less};
use std::fs;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Instant;
use tokio;
use tokio::fs as tokio_fs;
use tokio::io::AsyncWriteExt;

const MAX_HEADER_LEN: usize = 248;
const PACK_WIDTH: u8 = 248;
const MAX_EXT_ISS_LEN: usize = 165;
const MAX_ISS_LEN_B64: usize = 4 * (1 + MAX_EXT_ISS_LEN / 3);
const RSA_MODULUS_BIT_LEN: u16 = 2048;
const BYTE_BIT_LEN: u16 = 8;
const MODULUS_NUM_LIMBS: usize = 16; // 2048 / 128 = 16 limbs

/// Represents the structure expected in the input zklogin.json file.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ZkLoginData {
    proof_points: serde_json::Value, // Keep as Value for direct serialization
    iss_base64_details: IssBase64Details,
    header_base64: String,
    address_seed: String,
    extended_public_key: String,
    modulus: String, // Base64UrlUnpadded encoded
    max_epoch: u64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct IssBase64Details {
    value: String,
    index_mod_4: u8,
}

/// Represents the structure needed for ZkLoginInputs::from_json (first argument).
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ZkLoginJsonInput<'a> {
    proof_points: &'a serde_json::Value,
    iss_base64_details: &'a serde_json::Value,
    header_base64: &'a str,
}

/// Represents the final output structure (flat) from input-hash command.
/// This is also used as input for the prove command.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InputHashOutput {
    ephemeral_public_key_1: String,
    ephemeral_public_key_2: String,
    address_seed: String, // Keep original string representation
    max_epoch: String,
    issuer_base64: String, // Padded original string (might contain null characters)
    index_mod_4: String,
    header_base64: String, // Padded original string (might contain null characters)
    modulus: Vec<String>,  // 128-bit packed modulus Fr elements as strings
    hash: String,
    simple_hash: String,
    // v3 (extension): hashes with the RSA modulus folded into one field element
    simple_hash_v3: String,
    static_hash_v3: String,
}

/// Structure for the final proof JSON output.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProofOutput {
    proof: String,              // Serialized proof (e.g., base64 or hex)
    public_inputs: Vec<String>, // Public inputs as strings
}

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    InputHash {
        zklogin_json_path: PathBuf,
        #[arg(long)]
        debug: bool,
    },
    Prove {
        input_hash_json_path: PathBuf,
        #[arg(long)]
        wasm_path: PathBuf,
        #[arg(long)]
        r1cs_path: PathBuf,
        #[arg(long)]
        pk_path: Option<PathBuf>, // Optional path to load proving key
        #[arg(long)]
        save_pk_path: Option<PathBuf>, // Optional path to save proving key
        #[arg(long)]
        save_vk_path: Option<PathBuf>, // Optional path to save verification key
        #[arg(long)]
        debug: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::InputHash {
            zklogin_json_path,
            debug,
        } => calculate_input_hash(zklogin_json_path, debug),
        Commands::Prove {
            input_hash_json_path,
            wasm_path,
            r1cs_path,
            pk_path,
            save_pk_path,
            save_vk_path,
            debug,
        } => {
            prove_circuit(
                input_hash_json_path,
                wasm_path,
                r1cs_path,
                pk_path,
                save_pk_path,
                save_vk_path,
                debug,
            )
            .await
        },
    }
}

fn calculate_input_hash(zklogin_json_path: PathBuf, debug_mode: bool) -> Result<()> {
    let json_content = fs::read_to_string(&zklogin_json_path)
        .with_context(|| format!("Failed to read file: {:?}", zklogin_json_path))?;
    let zk_login_data: ZkLoginData = serde_json::from_str(&json_content)
        .context("Failed to deserialize zklogin.json content")?;

    if debug_mode {
        eprintln!("[{}] Starting calculations...", "Debug".blue());
    }

    // Extended Public Key
    let extended_public_key_biguint = BigUint::from_str(&zk_login_data.extended_public_key)
        .map_err(|e| anyhow!("Failed to parse extendedPublicKey: {}", e))?;
    let extended_public_key_bytes = extended_public_key_biguint.to_bytes_be();
    let (eph_pub_key_0, eph_pub_key_1) = split_to_two_frs(&extended_public_key_bytes)
        .map_err(|e| anyhow!("Failed to split ephemeral public key: {}", e))?;
    if debug_mode {
        eprintln!(
            "[{}] eph_pub_key_0 Fr: {}",
            "Debug".blue(),
            fr_to_string(&eph_pub_key_0).cyan()
        );
        eprintln!(
            "[{}] eph_pub_key_1 Fr: {}",
            "Debug".blue(),
            fr_to_string(&eph_pub_key_1).cyan()
        );
    }

    // Address Seed
    let address_seed_biguint = BigUint::from_str(&zk_login_data.address_seed)
        .map_err(|e| anyhow!("Failed to parse address seed: {}", e))?;
    let address_seed_f = Bn254Fr::from(address_seed_biguint.clone());
    if debug_mode {
        eprintln!(
            "[{}] address_seed: {}",
            "Debug".blue(),
            address_seed_biguint.to_string().green()
        );
        eprintln!(
            "[{}] address_seed Fr: {}",
            "Debug".blue(),
            fr_to_string(&address_seed_f).cyan()
        );
    }

    // Max Epoch
    let max_epoch_f: Bn254Fr = zk_login_data.max_epoch.into();
    if debug_mode {
        eprintln!(
            "[{}] max_epoch: {}",
            "Debug".blue(),
            zk_login_data.max_epoch.to_string().green()
        );
        eprintln!(
            "[{}] max_epoch Fr: {}",
            "Debug".blue(),
            fr_to_string(&max_epoch_f).cyan()
        );
    }

    // Issuer Base64
    let iss_base64_value = &zk_login_data.iss_base64_details.value;
    let iss_base64_bytes = pad_string_bytes(iss_base64_value, MAX_ISS_LEN_B64);
    let iss_base64_biguints = iss_base64_bytes
        .iter()
        .map(|b| BigUint::from(*b))
        .collect_vec();
    let iss_base64_f = hash_to_field(
        &iss_base64_biguints.as_slice(),
        BYTE_BIT_LEN,
        PACK_WIDTH,
    )
    .map_err(|e| anyhow!("Failed to hash issuer base64: {}", e))?;
    let packed_iss_b64 = convert_base_bytes(&iss_base64_bytes, PACK_WIDTH)?;
    if debug_mode {
        eprintln!(
            "[{}] iss_base64: \"{}\"",
            "Debug".blue(),
            iss_base64_value.yellow()
        );
        eprintln!(
            "[{}] iss_base64 bytes: {:?}",
            "Debug".blue(),
            iss_base64_bytes
        ); // Might be too verbose
        eprintln!(
            "[{}] iss_base64 Fr: {}",
            "Debug".blue(),
            fr_to_string(&iss_base64_f).cyan()
        );
        // Format the array elements before printing
        let packed_iss_b64_str = packed_iss_b64
            .iter()
            .map(|fr| fr_to_string(fr).cyan().to_string()) // Convert each element to a colored string
            .collect::<Vec<_>>()
            .join(", "); // Join them with a comma
        eprintln!(
            "[{}] packed_iss_b64: [{}]", // Print the joined string within brackets
            "Debug".blue(),
            packed_iss_b64_str
        );
    }

    // Index Mod 4
    let index_mod_4 = zk_login_data.iss_base64_details.index_mod_4;
    let index_mod_4_f: Bn254Fr = index_mod_4.into();
    if debug_mode {
        eprintln!(
            "[{}] index_mod_4: {}",
            "Debug".blue(),
            index_mod_4.to_string().green()
        );
        eprintln!(
            "[{}] index_mod_4 Fr: {}",
            "Debug".blue(),
            fr_to_string(&index_mod_4_f).cyan()
        );
    }

    // Header Base64
    let header_base64_value = &zk_login_data.header_base64;
    let header_base64_bytes = pad_string_bytes(header_base64_value, MAX_HEADER_LEN);
    let header_base64_biguints = header_base64_bytes
        .iter()
        .map(|b| BigUint::from(*b))
        .collect_vec();
    let header_f = hash_to_field(
        &header_base64_biguints.as_slice(),
        BYTE_BIT_LEN,
        PACK_WIDTH,
    )
    .map_err(|e| anyhow!("Failed to hash header base64: {}", e))?;
    let packed_header_b64 = convert_base_bytes(&header_base64_bytes, PACK_WIDTH)?;
    if debug_mode {
        eprintln!(
            "[{}] header_base64: \"{}\"",
            "Debug".blue(),
            header_base64_value.yellow()
        );
        eprintln!(
            "[{}] header_base64 bytes: {:?}",
            "Debug".blue(),
            header_base64_bytes
        );
        eprintln!(
            "[{}] header_base64 Fr: {}",
            "Debug".blue(),
            fr_to_string(&header_f).cyan()
        );
        // Format the array elements before printing
        let packed_header_b64_str = packed_header_b64
            .iter()
            .map(|fr| fr_to_string(fr).cyan().to_string()) // Convert each element to a colored string
            .collect::<Vec<_>>()
            .join(", "); // Join them with a comma
        eprintln!(
            "[{}] packed_header_b64: [{}]", // Print the joined string within brackets
            "Debug".blue(),
            packed_header_b64_str
        );
    }

    // Modulus
    let modulus_bytes = decode_base64url(&zk_login_data.modulus)?;
    let modulus_biguint = BigUint::from_bytes_be(&modulus_bytes);
    let modulus_packed_128 = convert_base(&[modulus_biguint.clone()], RSA_MODULUS_BIT_LEN, 128)?; // Used for simple hash & output
    let modulus_packed_default =
        convert_base(&[modulus_biguint.clone()], RSA_MODULUS_BIT_LEN, PACK_WIDTH)?;
    if debug_mode {
        eprintln!(
            "[{}] modulus: {}",
            "Debug".blue(),
            zk_login_data.modulus.yellow()
        );
        eprintln!("[{}] modulus bytes: {:?}", "Debug".blue(), modulus_bytes);
        eprintln!(
            "[{}] modulus int: {}",
            "Debug".blue(),
            modulus_biguint.to_string().green()
        );
        // Format the array elements before printing (packed 128)
        let modulus_packed_128_str = modulus_packed_128
            .iter()
            .map(|fr| fr_to_string(fr).cyan().to_string()) // Convert each element to a colored string
            .collect::<Vec<_>>()
            .join(", "); // Join them with a comma
        eprintln!(
            "[{}] modulus Fr array (packed 128): [{}]", // Print the joined string within brackets
            "Debug".blue(),
            modulus_packed_128_str
        );
        // Format the array elements before printing (packed default)
        let modulus_packed_default_str = modulus_packed_default
            .iter()
            .map(|fr| fr_to_string(fr).cyan().to_string()) // Convert each element to a colored string
            .collect::<Vec<_>>()
            .join(", "); // Join them with a comma
        eprintln!(
            "[{}] modulus Fr array (packed {}): [{}]", // Print the joined string within brackets
            "Debug".blue(),
            PACK_WIDTH,
            modulus_packed_default_str
        );
    }

    // Fastcrypto ZkLoginInputs Hash
    let inputs = {
        let iss_base64_details_json = serde_json::to_value(&zk_login_data.iss_base64_details)
            .context("Failed to serialize iss_base64_details")?;
        let zk_login_json_input = ZkLoginJsonInput {
            proof_points: &zk_login_data.proof_points,
            iss_base64_details: &iss_base64_details_json,
            header_base64: &zk_login_data.header_base64,
        };
        let inputs_json_string = serde_json::to_string(&zk_login_json_input)
            .context("Failed to serialize partial JSON for ZkLoginInputs")?;
        ZkLoginInputs::from_json(&inputs_json_string, &zk_login_data.address_seed)
            .map_err(|e| anyhow!("Failed to create ZkLoginInputs from JSON: {}", e))?
    };

    let inputs_hash = inputs
        .calculate_all_inputs_hash(
            &extended_public_key_bytes,
            &modulus_bytes,
            zk_login_data.max_epoch,
        )
        .map_err(|e| anyhow!("Failed to calculate all inputs hash: {}", e))?;

    // Simple Poseidon Hash (using pre-computed values)
    let inputs_hash_simple = calculate_simple_poseidon_hash(
        eph_pub_key_0,
        eph_pub_key_1,
        address_seed_f,
        max_epoch_f,
        &packed_iss_b64,
        index_mod_4_f,
        &packed_header_b64,
        &modulus_packed_128,
    )
    .map_err(|e| anyhow!("Failed to calculate simple poseidon hash: {}", e))?;

    if debug_mode {
        eprintln!(
            "[{}] Final hash: {}",
            "Debug".blue(),
            inputs_hash.to_string().magenta().bold()
        );
        eprintln!(
            "[{}] Final simple hash: {}",
            "Debug".blue(),
            inputs_hash_simple.to_string().magenta().bold()
        );
    }

    // Construct final output object (only essential fields)
    // V3 (extension): modulus_F = hash_to_field(modulus, 2048, 248); chain with 1 element
    let modulus_f = hash_to_field(
        &[BigUint::from_bytes_be(&modulus_bytes)],
        RSA_MODULUS_BIT_LEN,
        PACK_WIDTH,
    )?;
    let simple_hash_v3 = calculate_simple_poseidon_hash_v3(
        eph_pub_key_0,
        eph_pub_key_1,
        address_seed_f,
        max_epoch_f,
        &packed_iss_b64,
        index_mod_4_f,
        &packed_header_b64,
        modulus_f,
    )?;
    // h2_static = chain(0, issuer, indexMod4, header, modulus_F)
    let static_hash_v3 = {
        let mut h = SimpleHasher::new(); // digest inicial = 0; update(issuer[0]) => H2(0, issuer[0])
        h.update_multiple(&packed_iss_b64)?;
        h.update(index_mod_4_f)?;
        h.update_multiple(&packed_header_b64)?;
        h.update(modulus_f)?;
        h.finalize()
    };

    let output_data = InputHashOutput {
        ephemeral_public_key_1: fr_to_string(&eph_pub_key_0),
        ephemeral_public_key_2: fr_to_string(&eph_pub_key_1),
        address_seed: zk_login_data.address_seed.clone(),
        max_epoch: fr_to_string(&max_epoch_f),
        issuer_base64: format!(
            "{}{}",
            iss_base64_value,
            "\u{0000}".repeat(MAX_ISS_LEN_B64 - iss_base64_value.len())
        ),
        index_mod_4: fr_to_string(&index_mod_4_f),
        header_base64: format!(
            "{}{}",
            header_base64_value,
            "\u{0000}".repeat(MAX_HEADER_LEN - header_base64_value.len())
        ),
        modulus: modulus_packed_128.iter().map(fr_to_string).collect(),
        simple_hash: inputs_hash_simple.to_string(),
        hash: inputs_hash.to_string(),
        simple_hash_v3: simple_hash_v3.to_string(),
        static_hash_v3: static_hash_v3.to_string(),
    };

    // Serialize and print final JSON output to stdout
    let json_output =
        serde_json::to_string_pretty(&output_data).context("Failed to serialize output to JSON")?; // Use pretty print
    println!("{}", json_output);

    Ok(())
}

async fn prove_circuit(
    input_hash_json_path: PathBuf,
    wasm_path: PathBuf,
    r1cs_path: PathBuf,
    pk_path: Option<PathBuf>,
    save_pk_path: Option<PathBuf>,
    save_vk_path: Option<PathBuf>,
    debug_mode: bool,
) -> Result<()> {
    let start_time = Instant::now();

    // 1. Read and Parse Input JSON
    if debug_mode {
        eprintln!(
            "[{}] Reading input hash JSON: {}",
            "Debug".blue(),
            input_hash_json_path.display()
        );
    }
    let json_content = tokio_fs::read_to_string(&input_hash_json_path)
        .await
        .with_context(|| format!("Failed to read file: {:?}", input_hash_json_path))?;
    let input_data: InputHashOutput = serde_json::from_str(&json_content)
        .context("Failed to deserialize input hash JSON content")?;

    // 2. Load Circom Configuration
    if debug_mode {
        eprintln!(
            "[{}] Loading circuit: WASM='{}', R1CS='{}'",
            "Debug".blue(),
            wasm_path.display(),
            r1cs_path.display()
        );
    }
    let cfg = CircomConfig::<Fr>::new(wasm_path.clone(), r1cs_path.clone())
        .map_err(|e| anyhow!("Failed to create CircomConfig: {}", e))?;

    // 3. Prepare Circom Inputs
    let mut builder = CircomBuilder::new(cfg);
    if debug_mode {
        eprintln!("[{}] Preparing circuit inputs...", "Debug".blue());
    }

    // Helper to parse Fr string to BigUint
    let parse_fr_string = |s: &str, name: &str| -> Result<BigUint> {
        BigUint::from_str(s).map_err(|e| anyhow!("Failed to parse {} string '{}': {}", name, s, e))
    };

    builder.push_input(
        "ephemeralPublicKey1",
        parse_fr_string(&input_data.ephemeral_public_key_1, "ephemeralPublicKey1")?,
    );
    builder.push_input(
        "ephemeralPublicKey2",
        parse_fr_string(&input_data.ephemeral_public_key_2, "ephemeralPublicKey2")?,
    );
    builder.push_input(
        "addressSeed",
        parse_fr_string(&input_data.address_seed, "addressSeed")?,
    );
    builder.push_input(
        "maxEpoch",
        parse_fr_string(&input_data.max_epoch, "maxEpoch")?,
    );
    builder.push_input(
        "indexMod4",
        parse_fr_string(&input_data.index_mod_4, "indexMod4")?,
    );
    builder.push_input(
        "expectedAllInputsHash",
        parse_fr_string(&input_data.hash, "expectedAllInputsHash")?,
    );
    builder.push_input(
        "expectedSimplePoseidonHash",
        parse_fr_string(&input_data.simple_hash, "expectedSimplePoseidonHash")?,
    );

    // Handle issuerBase64 (string with potential null bytes)
    let issuer_bytes = input_data.issuer_base64.as_bytes();
    if issuer_bytes.len() != MAX_ISS_LEN_B64 {
        return Err(anyhow!(
            "Issuer base64 length mismatch: Expected {}, got {}",
            MAX_ISS_LEN_B64,
            issuer_bytes.len()
        ));
    }
    let issuer_biguints: Vec<BigUint> = issuer_bytes.iter().map(|&b| BigUint::from(b)).collect();
    for el in issuer_biguints.iter() {
        builder.push_input("issuerBase64", el.clone());
    }
    if debug_mode {
        eprintln!(
            "[{}] Pushed issuerBase64 ({} bytes)",
            "Debug".blue(),
            issuer_bytes.len()
        );
    }

    // Handle headerBase64 (string with potential null bytes)
    let header_bytes = input_data.header_base64.as_bytes();
    if header_bytes.len() != MAX_HEADER_LEN {
        return Err(anyhow!(
            "Header base64 length mismatch: Expected {}, got {}",
            MAX_HEADER_LEN,
            header_bytes.len()
        ));
    }
    let header_biguints: Vec<BigUint> = header_bytes.iter().map(|&b| BigUint::from(b)).collect();
    for el in header_biguints.iter() {
        builder.push_input("headerBase64", el.clone());
    }
    if debug_mode {
        eprintln!(
            "[{}] Pushed headerBase64 ({} bytes)",
            "Debug".blue(),
            header_bytes.len()
        );
    }

    // Handle modulus (Vec<String>)
    if input_data.modulus.len() != MODULUS_NUM_LIMBS {
        return Err(anyhow!(
            "Modulus array length mismatch: Expected {}, got {}",
            MODULUS_NUM_LIMBS,
            input_data.modulus.len()
        ));
    }
    let modulus_biguints: Vec<BigUint> = input_data
        .modulus
        .iter()
        .enumerate()
        .map(|(i, s)| parse_fr_string(s, &format!("modulus[{}]", i)))
        .collect::<Result<Vec<_>>>()?;
    for el in modulus_biguints.iter() {
        builder.push_input("modulus", el.clone());
    }
    if debug_mode {
        eprintln!(
            "[{}] Pushed modulus ({} limbs)",
            "Debug".blue(),
            input_data.modulus.len()
        );
    }

    // 4. Setup & Proving Key Handling
    let mut rng = thread_rng();
    let params: ProvingKey<Bn254>;

    if let Some(ref load_path) = pk_path {
        if debug_mode {
            eprintln!(
                "[{}] Loading proving key from: {}",
                "Debug".blue(),
                load_path.display()
            );
        }
        let pk_bytes = tokio_fs::read(load_path)
            .await
            .with_context(|| format!("Failed to read proving key file: {:?}", load_path))?;
        params = ProvingKey::<Bn254>::deserialize_uncompressed(&pk_bytes[..])
            .map_err(|e| anyhow!("Failed to deserialize proving key: {}", e))?;
        if debug_mode {
            eprintln!("[{}] Proving key loaded successfully.", "Time".green(),);
        }
    } else {
        if debug_mode {
            eprintln!(
                "[{}] Setting up circuit and generating proving key (takes time)...",
                "Setup".yellow()
            );
        }
        let setup_start = Instant::now();
        // Create an empty instance for setup
        let circom = builder.setup();
        params = Groth16::<Bn254>::generate_random_parameters_with_reduction(circom, &mut rng)
            .context("Failed to generate Groth16 parameters")?;
        let setup_duration = setup_start.elapsed();
        if debug_mode {
            eprintln!(
                "[{}] Proving key generated in {:.2?}.",
                "Time".green(),
                setup_duration
            );
        }

        if let Some(ref save_path) = save_pk_path {
            if debug_mode {
                eprintln!(
                    "[{}] Saving proving key to: {}",
                    "Debug".blue(),
                    save_path.display()
                );
            }
            let mut pk_bytes = Vec::new();
            params
                .serialize_uncompressed(&mut pk_bytes)
                .map_err(|e| anyhow!("Failed to serialize proving key: {}", e))?;

            let mut file = tokio_fs::File::create(save_path)
                .await
                .with_context(|| format!("Failed to create proving key file: {:?}", save_path))?;
            file.write_all(&pk_bytes)
                .await
                .with_context(|| format!("Failed to write proving key file: {:?}", save_path))?;

            if debug_mode {
                eprintln!("[{}] Proving key saved successfully.", "Time".green(),);
            }
        }
    }

    // Setup phase (in both branches)
    let vk = params.vk.clone();

    // 5. Build Circuit & Generate Proof
    if debug_mode {
        eprintln!("[{}] Building circuit instance...", "Debug".blue());
    }
    let circom = match builder.build() {
        Ok(c) => c,
        Err(e) => {
            if debug_mode {
                eprintln!("[{}] Circuit build error: {}", "Error".red(), e);
                eprintln!(
                    "[{}] This might be caused by mismatched circuit inputs or memory constraints.",
                    "Info".yellow()
                );
            }
            return Err(anyhow!("Failed to build Circom instance: {}", e));
        }
    };
    let inputs = circom
        .get_public_inputs()
        .ok_or_else(|| anyhow!("Failed to get public inputs"))?;

    // After generating the params (in the else branch)
    if let Some(ref save_vk_path) = save_vk_path {
        if debug_mode {
            eprintln!(
                "[{}] Generating and saving verification key JSON to: {}",
                "Debug".blue(),
                save_vk_path.display()
            );
        }

        let vk_json =
            export_verifier_key(&vk, inputs.len() as u64).context("Failed to export verification key to JSON")?;

        tokio_fs::write(save_vk_path, vk_json)
            .await
            .with_context(|| {
                format!("Failed to write verification key file: {:?}", save_vk_path)
            })?;

        if debug_mode {
            eprintln!("[{}] Verification key saved successfully.", "Time".green(),);
        }
    }

    if debug_mode {
        eprintln!("[{}] Generating proof...", "Prove".yellow());
    }
    let proof_start = Instant::now();
    let proof = Groth16::<Bn254>::prove(&params, circom, &mut rng)
        .context("Failed to generate Groth16 proof")?;
    let proof_duration = proof_start.elapsed();
    if debug_mode {
        eprintln!(
            "[{}] Proof generated in {:.2?}.",
            "Time".green(),
            proof_duration
        );
    }

    // 6. Serialize Proof and Public Inputs
    let mut proof_bytes = Vec::new();
    proof
        .serialize_uncompressed(&mut proof_bytes)
        .map_err(|e| anyhow!("Failed to serialize proof: {}", e))?;
    let proof_hex = hex::encode(&proof_bytes); // More common than base64 for proofs

    let public_inputs_str: Vec<String> = inputs.iter().map(|i| i.to_string()).collect();

    let output_data = ProofOutput {
        proof: proof_hex,
        public_inputs: public_inputs_str,
    };

    // 7. Print Output JSON
    let json_output = serde_json::to_string_pretty(&output_data)
        .context("Failed to serialize proof output to JSON")?;
    println!("{}", json_output);

    let total_duration = start_time.elapsed();
    if debug_mode {
        eprintln!(
            "[{}] Total proving time: {:.2?}.",
            "Time".green(),
            total_duration
        );
    }

    Ok(())
}

/// Stringifies a Bn254Fr field element.
fn fr_to_string(fr: &Bn254Fr) -> String {
    let mut string = fr.to_string();
    if string == "" {
        string = "0".to_string();
    }
    string
}

/// Decodes a Base64UrlUnpadded string into bytes.
fn decode_base64url(encoded: &str) -> Result<Vec<u8>> {
    Base64UrlUnpadded::decode_vec(encoded)
        .map_err(|e| anyhow!("Failed to decode Base64URL string '{}': {}", encoded, e))
}

/// Pads a string with null bytes to the right to reach a specific length.
fn pad_string_bytes(s: &str, len: usize) -> Vec<u8> {
    let mut bytes = s.as_bytes().to_vec();
    if bytes.len() < len {
        // Only resize if shorter
        bytes.resize(len, 0);
    } else if bytes.len() > len {
        // Truncate if longer (shouldn't happen with validation, but safety)
        bytes.truncate(len);
    }
    bytes
}

/// Converts a byte slice into packed field elements.
fn convert_base_bytes(bytes: &[u8], pack_width: u8) -> FastCryptoResult<Vec<Bn254Fr>> {
    let biguints = bytes.iter().map(|b| BigUint::from(*b)).collect_vec();
    convert_base(&biguints, BYTE_BIT_LEN, pack_width)
}

/// Implements the simple Poseidon hash as defined in the ZkLogin system
/// This matches the Solidity implementation in ZkLoginHashing.update and _poseidonT3
pub struct SimpleHasher {
    digest: Bn254Fr,
}

impl SimpleHasher {
    /// Creates a new SimpleHasher with an initial digest of 0
    pub fn new() -> Self {
        Self {
            digest: Bn254Fr::from(0u64),
        }
    }

    /// Updates the cumulative hash with a new field element value
    /// Equivalent to the `update` function in ZkLoginHashing
    pub fn update(&mut self, value_fr: Bn254Fr) -> FastCryptoResult<()> {
        // Update digest using Poseidon hash (equivalent to _poseidonT3)
        self.digest = poseidon_zk_login(&[self.digest, value_fr])?;
        Ok(())
    }

    /// Updates the cumulative hash with multiple field element values
    pub fn update_multiple(&mut self, values: &[Bn254Fr]) -> FastCryptoResult<()> {
        for value in values {
            self.update(*value)?; // Pass Bn254Fr directly
        }
        Ok(())
    }

    /// Finalizes the hash and returns the result
    pub fn finalize(&self) -> Bn254Fr {
        self.digest
    }
}

/// V3 (extension): cumulative chain with the RSA modulus folded into one field element.
fn calculate_simple_poseidon_hash_v3(
    ephemeral_pubkey_0: Bn254Fr,
    ephemeral_pubkey_1: Bn254Fr,
    address_seed: Bn254Fr,
    exp_block: Bn254Fr,
    packed_iss_b64: &[Bn254Fr],
    iss_index_in_payload_mod4: Bn254Fr,
    packed_header_b64: &[Bn254Fr],
    modulus_f: Bn254Fr,
) -> FastCryptoResult<Bn254Fr> {
    let mut hasher = SimpleHasher::new();
    hasher.update(ephemeral_pubkey_0)?;
    hasher.update(ephemeral_pubkey_1)?;
    hasher.update(address_seed)?;
    hasher.update(exp_block)?;
    hasher.update_multiple(packed_iss_b64)?;
    hasher.update(iss_index_in_payload_mod4)?;
    hasher.update_multiple(packed_header_b64)?;
    hasher.update(modulus_f)?;
    Ok(hasher.finalize())
}

/// Calculates the simple Poseidon hash using pre-computed field elements and packed values.
/// This matches the _simplePoseidonHash function in ZkLoginProof
/// IMPORTANT: This uses the PACK_WIDTH (248) packed values for header/issuer and 128-bit for modulus.
pub fn calculate_simple_poseidon_hash(
    ephemeral_pubkey_0: Bn254Fr,
    ephemeral_pubkey_1: Bn254Fr,
    address_seed: Bn254Fr,
    exp_block: Bn254Fr,
    packed_iss_b64: &[Bn254Fr], // Expects 248-bit packed
    iss_index_in_payload_mod4: Bn254Fr,
    packed_header_b64: &[Bn254Fr],  // Expects 248-bit packed
    packed_modulus_128: &[Bn254Fr], // Expects 128-bit packed
) -> FastCryptoResult<Bn254Fr> {
    let mut hasher = SimpleHasher::new();

    hasher.update(ephemeral_pubkey_0)?;
    hasher.update(ephemeral_pubkey_1)?;
    hasher.update(address_seed)?;
    hasher.update(exp_block)?;
    hasher.update_multiple(packed_iss_b64)?;
    hasher.update(iss_index_in_payload_mod4)?;
    hasher.update_multiple(packed_header_b64)?;
    hasher.update_multiple(packed_modulus_128)?; // Use 128-bit packed modulus here

    Ok(hasher.finalize())
}

// From https://github.com/MystenLabs/fastcrypto/blob/0acf0ff1a163c60e0dec1e16e4fbad4a4cf853bd/fastcrypto-zkp/src/bn254/zk_login.rs
fn poseidon_zk_login(inputs: &[Bn254Fr]) -> FastCryptoResult<Bn254Fr> {
    if inputs.is_empty() || inputs.len() > 32 {
        return Err(FastCryptoError::InputLengthWrong(inputs.len()));
    }
    poseidon_merkle_tree(&inputs.iter().map(|x| FieldElement::from(*x)).collect_vec())
        .map(|x| x.into())
}

// From https://github.com/MystenLabs/fastcrypto/blob/0acf0ff1a163c60e0dec1e16e4fbad4a4cf853bd/fastcrypto-zkp/src/bn254/zk_login.rs
fn hash_to_field(
    input: &[BigUint],
    in_width: u16,
    pack_width: u8,
) -> Result<Bn254Fr, FastCryptoError> {
    let packed = convert_base(input, in_width, pack_width)?;
    poseidon_zk_login(&packed)
}

// From https://github.com/MystenLabs/fastcrypto/blob/0acf0ff1a163c60e0dec1e16e4fbad4a4cf853bd/fastcrypto-zkp/src/bn254/zk_login.rs
fn convert_base(
    in_arr: &[BigUint],
    in_width: u16,
    out_width: u8,
) -> Result<Vec<Bn254Fr>, FastCryptoError> {
    if out_width == 0 {
        return Err(FastCryptoError::InvalidInput);
    }
    let bits = big_int_array_to_bits(in_arr, in_width as usize)?;
    let mut packed: Vec<Bn254Fr> = bits
        .rchunks(out_width as usize)
        .map(|chunk| Bn254Fr::from(BigUint::from_radix_be(chunk, 2).unwrap()))
        .collect();
    packed.reverse();
    match packed.len() != (in_arr.len() * in_width as usize).div_ceil(out_width as usize) {
        true => Err(FastCryptoError::InvalidInput),
        false => Ok(packed),
    }
}

// From https://github.com/MystenLabs/fastcrypto/blob/0acf0ff1a163c60e0dec1e16e4fbad4a4cf853bd/fastcrypto-zkp/src/bn254/zk_login.rs
fn big_int_array_to_bits(integers: &[BigUint], intended_size: usize) -> FastCryptoResult<Vec<u8>> {
    integers
        .iter()
        .map(|integer| {
            let bits = integer.to_radix_be(2);
            match bits.len().cmp(&intended_size) {
                Less => {
                    let extra_bits = intended_size - bits.len();
                    let mut padded = vec![0; extra_bits];
                    padded.extend(bits);
                    Ok(padded)
                }
                Equal => Ok(bits),
                Greater => Err(FastCryptoError::InvalidInput),
            }
        })
        .flatten_ok()
        .collect()
}

/// Creates a verifier contract JSON for Ethereum deployment
fn export_verifier_key(vk: &ark_groth16::VerifyingKey<Bn254>, n_public: u64) -> Result<String> {
    use ark_bn254::{G1Affine, G2Affine};
    use ark_serialize::CanonicalSerialize;
    use serde_json::{json, Value};

    // Helper to convert G1 point to JSON array of hex strings
    let g1_to_json = |p: &G1Affine| -> Result<Value> {
        let mut x_bytes = Vec::new();
        p.x.serialize_uncompressed(&mut x_bytes)
            .map_err(|e| anyhow!("Failed to serialize G1 x coordinate: {}", e))?;
        let x = hex::encode(&x_bytes);

        let mut y_bytes = Vec::new();
        p.y.serialize_uncompressed(&mut y_bytes)
            .map_err(|e| anyhow!("Failed to serialize G1 y coordinate: {}", e))?;
        let y = hex::encode(&y_bytes);

        Ok(json!([format!("0x{}", x), format!("0x{}", y)]))
    };

    // Helper to convert G2 point to JSON array of hex strings
    // G2 points use a different format for Ethereum compatibility
    let g2_to_json = |p: &G2Affine| -> Result<Value> {
        let mut x_c1_bytes = Vec::new();
        p.x.c1
            .serialize_uncompressed(&mut x_c1_bytes)
            .map_err(|e| anyhow!("Failed to serialize G2 x.c1 coordinate: {}", e))?;
        let x_c1 = hex::encode(&x_c1_bytes);

        let mut x_c0_bytes = Vec::new();
        p.x.c0
            .serialize_uncompressed(&mut x_c0_bytes)
            .map_err(|e| anyhow!("Failed to serialize G2 x.c0 coordinate: {}", e))?;
        let x_c0 = hex::encode(&x_c0_bytes);

        let mut y_c1_bytes = Vec::new();
        p.y.c1
            .serialize_uncompressed(&mut y_c1_bytes)
            .map_err(|e| anyhow!("Failed to serialize G2 y.c1 coordinate: {}", e))?;
        let y_c1 = hex::encode(&y_c1_bytes);

        let mut y_c0_bytes = Vec::new();
        p.y.c0
            .serialize_uncompressed(&mut y_c0_bytes)
            .map_err(|e| anyhow!("Failed to serialize G2 y.c0 coordinate: {}", e))?;
        let y_c0 = hex::encode(&y_c0_bytes);

        // Note the ordering for Ethereum: c1 first, then c0
        Ok(json!([
            [format!("0x{}", x_c1), format!("0x{}", x_c0)],
            [format!("0x{}", y_c1), format!("0x{}", y_c0)]
        ]))
    };

    // Convert each IC coordinate
    let mut ic_json = Vec::new();
    for ic in &vk.gamma_abc_g1 {
        ic_json.push(g1_to_json(ic)?);
    }

    // Build the final JSON structure
    let verifier_json = json!({
        "vk_alpha_1": g1_to_json(&vk.alpha_g1)?,
        "vk_beta_2": g2_to_json(&vk.beta_g2)?,
        "vk_gamma_2": g2_to_json(&vk.gamma_g2)?,
        "vk_delta_2": g2_to_json(&vk.delta_g2)?,
        "IC": ic_json,
        "nPublic": n_public
    });

    Ok(serde_json::to_string_pretty(&verifier_json)?)
}
