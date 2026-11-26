// Gokiebox: intercambio de claves (KeyExchange) de hbbs para conexiones TCP (puerto 21116).
//
// El servidor de codigo abierto no lo implementa; el cliente RustDesk 1.5.x lo espera para
// cifrar la conexion con hbbs (`secure_tcp` / `secure_tcp_required` en src/common.rs del
// cliente, `Encrypt` en libs/hbb_common/src/tcp.rs @ fae47e0). Aqui se replica el lado
// "responder" de ese protocolo:
//
//  1. Al aceptar la conexion, hbbs manda (en claro)
//       KeyExchange { keys: [sign(pk_efimera)], version: 1, signed_params: sign("rdkx-params" ++ KxParams{pk, version}) }
//     firmado con la clave privada ed25519 del servidor (data/id_ed25519). El bit 255 de la
//     pk X25519 firmada se enciende: asi el cliente EXIGE signed_params (no hay downgrade).
//  2. Si el primer mensaje del cliente es KeyExchange { keys: [pk_cliente, clave_sellada], version },
//     se abre la clave simetrica sellada con box_ (nonce cero) y desde ahi todo el stream va
//     cifrado con secretbox: version 1 = una subclave por sentido derivada del transcript
//     (generichash), version 0 = la misma clave en ambos sentidos (clientes antiguos).
//  3. Si el primer mensaje NO es KeyExchange (cliente que no cifra), se sigue en claro como
//     siempre. Los clientes ignoran un KeyExchange que no pidieron (get_next_nonkeyexchange_msg).
//
// La version de protobuf de libs/hbb_common de este servidor no tiene los campos `version` /
// `signed_params` de KeyExchange ni el mensaje KxParams, por eso se codifican a mano.

use hbb_common::bytes::{BufMut, BytesMut};
use sodiumoxide::crypto::{box_, generichash, secretbox, sign};
use std::io::{Error, ErrorKind};

/// Version mas nueva que habla este servidor (igual a hbb_common::tcp::KX_VERSION_LATEST @ fae47e0).
pub const KX_VERSION_LATEST: u32 = 1;
const KX_PARAMS_DOMAIN: &[u8] = b"rdkx-params";
const KX_SPLIT_CONTEXT: &[u8] = b"rdkx-spl";
const KX_SPLIT_INITIATOR: u8 = 1;
const KX_SPLIT_RESPONDER: u8 = 2;
/// Numero de campo de KeyExchange dentro de RendezvousMessage.
const RENDEZVOUS_KEY_EXCHANGE: u32 = 25;

/// Estado del lado servidor antes de recibir la respuesta del cliente.
pub struct ServerKx {
    /// pk X25519 tal como se firmo (con el bit 255 encendido).
    signed_pk: [u8; 32],
    our_sk: box_::SecretKey,
}

/// Cifrado de un stream ya negociado (mismo formato que hbb_common::tcp::Encrypt).
/// Se clona: una copia solo cifra (va con el Sink) y otra solo descifra (lazo de lectura).
#[derive(Clone)]
pub struct Cipher {
    send_key: secretbox::Key,
    recv_key: secretbox::Key,
    send_seq: u64,
    recv_seq: u64,
}

// ---------- protobuf minimo ----------
fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn put_bytes(out: &mut Vec<u8>, field: u32, data: &[u8]) {
    put_varint(out, ((field as u64) << 3) | 2);
    put_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn put_uint(out: &mut Vec<u8>, field: u32, v: u64) {
    put_varint(out, (field as u64) << 3);
    put_varint(out, v);
}

fn get_varint(buf: &[u8], i: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    let mut shift = 0;
    loop {
        let b = *buf.get(*i)?;
        *i += 1;
        if shift >= 64 {
            return None;
        }
        v |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some(v);
        }
        shift += 7;
    }
}

/// Recorre los campos de un mensaje: (numero, tipo, valor varint, bytes).
fn fields(buf: &[u8]) -> Option<Vec<(u32, u64, &[u8])>> {
    let mut i = 0;
    let mut out = Vec::new();
    while i < buf.len() {
        let key = get_varint(buf, &mut i)?;
        let (num, wt) = ((key >> 3) as u32, key & 7);
        match wt {
            0 => {
                let v = get_varint(buf, &mut i)?;
                out.push((num, v, &buf[0..0]));
            }
            2 => {
                let l = get_varint(buf, &mut i)? as usize;
                let end = i.checked_add(l)?;
                let d = buf.get(i..end)?;
                i = end;
                out.push((num, 0, d));
            }
            1 => i = i.checked_add(8)?,
            5 => i = i.checked_add(4)?,
            _ => return None,
        }
    }
    if i != buf.len() {
        return None;
    }
    Some(out)
}

/// Si `msg` es un RendezvousMessage con KeyExchange, devuelve (keys, version).
pub fn parse_key_exchange(msg: &[u8]) -> Option<(Vec<Vec<u8>>, u32)> {
    let outer = fields(msg)?;
    if outer.len() != 1 || outer[0].0 != RENDEZVOUS_KEY_EXCHANGE {
        return None;
    }
    let mut keys = Vec::new();
    let mut version = 0u32;
    for (num, v, d) in fields(outer[0].2)? {
        match num {
            1 => keys.push(d.to_vec()),
            2 => version = v.min(u32::MAX as u64) as u32,
            _ => {}
        }
    }
    Some((keys, version))
}

impl ServerKx {
    /// Crea la pk efimera y el KeyExchange (ya serializado como RendezvousMessage) a mandar.
    pub fn new(server_sk: &sign::SecretKey) -> (Self, Vec<u8>) {
        let (pk, our_sk) = box_::gen_keypair();
        let mut signed_pk = pk.0;
        // Marca de "servidor que firma sus parametros" (X25519 ignora este bit).
        signed_pk[31] |= 0x80;
        let mut params = KX_PARAMS_DOMAIN.to_vec();
        put_bytes(&mut params, 1, &signed_pk);
        put_uint(&mut params, 2, KX_VERSION_LATEST as u64);
        let mut ex = Vec::new();
        put_bytes(&mut ex, 1, &sign::sign(&signed_pk, server_sk));
        put_uint(&mut ex, 2, KX_VERSION_LATEST as u64);
        put_bytes(&mut ex, 3, &sign::sign(&params, server_sk));
        let mut msg = Vec::new();
        put_bytes(&mut msg, RENDEZVOUS_KEY_EXCHANGE, &ex);
        (Self { signed_pk, our_sk }, msg)
    }

    /// Procesa el KeyExchange del cliente (keys = [pk_cliente, clave_sellada], version elegida).
    pub fn finish(self, keys: &[Vec<u8>], picked: u32) -> Result<Cipher, String> {
        if keys.len() != 2 || keys[0].len() != box_::PUBLICKEYBYTES {
            return Err("invalid key exchange message".into());
        }
        if picked > KX_VERSION_LATEST {
            return Err(format!("unsupported key exchange version {}", picked));
        }
        let mut their = [0u8; box_::PUBLICKEYBYTES];
        their.copy_from_slice(&keys[0]);
        let nonce = box_::Nonce([0u8; box_::NONCEBYTES]);
        let key = box_::open(&keys[1], &nonce, &box_::PublicKey(their), &self.our_sk)
            .map_err(|_| "box decryption failure".to_string())?;
        if key.len() != secretbox::KEYBYTES {
            return Err("invalid secret key length".into());
        }
        let mut k = [0u8; secretbox::KEYBYTES];
        k.copy_from_slice(&key);
        let key = secretbox::Key(k);
        if picked == 0 {
            // Esquema original: una clave para ambos sentidos.
            return Ok(Cipher {
                send_key: key.clone(),
                recv_key: key,
                send_seq: 0,
                recv_seq: 0,
            });
        }
        // Version 1: el cliente es el "initiator" (mando la clave sellada); hbbs el responder.
        let derive = |dir: u8| -> Result<secretbox::Key, String> {
            let failed = |_| "key derivation failed".to_string();
            let mut h = generichash::State::new(Some(secretbox::KEYBYTES), Some(&key.0))
                .map_err(failed)?;
            for part in [
                KX_SPLIT_CONTEXT,
                &[dir][..],
                &KX_VERSION_LATEST.to_le_bytes()[..], // advertised (lo que mandamos)
                &picked.to_le_bytes()[..],
                &their[..],          // initiator_pk
                &self.signed_pk[..], // responder_pk, tal como se firmo
            ] {
                h.update(part).map_err(failed)?;
            }
            let d = h.finalize().map_err(failed)?;
            let mut sk = [0u8; secretbox::KEYBYTES];
            sk.copy_from_slice(d.as_ref());
            Ok(secretbox::Key(sk))
        };
        Ok(Cipher {
            send_key: derive(KX_SPLIT_RESPONDER)?,
            recv_key: derive(KX_SPLIT_INITIATOR)?,
            send_seq: 0,
            recv_seq: 0,
        })
    }
}

fn nonce(seq: u64) -> secretbox::Nonce {
    let mut n = secretbox::Nonce([0u8; secretbox::NONCEBYTES]);
    n.0[..8].copy_from_slice(&seq.to_le_bytes());
    n
}

impl Cipher {
    /// Igual que hbb_common::tcp::Encrypt::enc.
    pub fn enc(&mut self, data: &[u8]) -> Vec<u8> {
        self.send_seq += 1;
        secretbox::seal(data, &nonce(self.send_seq), &self.send_key)
    }

    /// Igual que hbb_common::tcp::Encrypt::dec (incluido no tocar frames de <= 1 byte).
    pub fn dec(&mut self, bytes: &mut BytesMut) -> Result<(), Error> {
        if bytes.len() <= 1 {
            return Ok(());
        }
        self.recv_seq += 1;
        match secretbox::open(bytes, &nonce(self.recv_seq), &self.recv_key) {
            Ok(res) => {
                bytes.clear();
                bytes.put_slice(&res);
                Ok(())
            }
            Err(()) => Err(Error::new(ErrorKind::Other, "decryption error")),
        }
    }
}
