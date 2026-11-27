using System;
using System.Collections.Generic;
using System.IO;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using OsslPemReader = Org.BouncyCastle.OpenSsl.PemReader;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.IO.Pem;
using Org.BouncyCastle.X509;

namespace Memoria.Signing
{
    public static class PemUtil
    {
        public static string ToPem(X509Certificate cert) => Write(new PemObject("CERTIFICATE", cert.GetEncoded()));

        public static string ToPem(IEnumerable<X509Certificate> certs)
        {
            var sb = new System.Text.StringBuilder();
            foreach (var c in certs) sb.Append(ToPem(c));
            return sb.ToString();
        }

        public static string PrivateKeyToPem(AsymmetricKeyParameter key) =>
            Write(new PemObject("PRIVATE KEY", PrivateKeyInfoFactory.CreatePrivateKeyInfo(key).GetEncoded()));

        public static string Write(PemObject obj)
        {
            using (var sw = new StringWriter())
            {
                var w = new Org.BouncyCastle.Utilities.IO.Pem.PemWriter(sw);
                w.WriteObject(obj);
                w.Writer.Flush();
                return sw.ToString();
            }
        }

        public static AsymmetricKeyParameter ReadPrivateKey(string pem)
        {
            using (var r = new OsslPemReader(new StringReader(pem)))
            {
                object o = r.ReadObject();
                if (o is AsymmetricCipherKeyPair kp) return kp.Private;
                if (o is AsymmetricKeyParameter k && k.IsPrivate) return k;
                throw new SigningException("File does not contain a supported private key.");
            }
        }

        /// <summary>Derives the public key from an EC private key.</summary>
        public static AsymmetricKeyParameter PublicFromPrivate(AsymmetricKeyParameter priv)
        {
            var ec = priv as ECPrivateKeyParameters ?? throw new SigningException("Only EC keys are supported.");
            var q = ec.Parameters.G.Multiply(ec.D).Normalize();
            return new ECPublicKeyParameters(ec.AlgorithmName, q, ec.PublicKeyParamSet);
        }

        public static List<X509Certificate> ReadCertificates(string pemOrDerText)
        {
            var list = new List<X509Certificate>();
            using (var r = new Org.BouncyCastle.Utilities.IO.Pem.PemReader(new StringReader(pemOrDerText)))
            {
                PemObject o;
                while ((o = r.ReadPemObject()) != null)
                {
                    if (o.Type == "CERTIFICATE" || o.Type == "X509 CERTIFICATE")
                        list.Add(new X509CertificateParser().ReadCertificate(o.Content));
                }
            }
            return list;
        }

        public static AsymmetricKeyParameter ReadPublicKeyFromCertificatePem(string pem)
        {
            var certs = ReadCertificates(pem);
            if (certs.Count == 0) throw new SigningException("No certificate found in PEM.");
            return certs[0].GetPublicKey();
        }

        public static string Hex(byte[] b) => BitConverter.ToString(b).Replace("-", "").ToLowerInvariant();
        public static string SerialHex(BigInteger serial) => serial.ToString(16);
    }
}
