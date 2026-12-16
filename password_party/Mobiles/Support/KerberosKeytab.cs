// BCL-only helpers for Windows PowerShell 5.1 and PowerShell 7.
// RFC 3962 string-to-key; MIT FILE keytab v2. No password reset or native processes.
using System;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;

namespace MobileKerberos
{
    public static class Keytab
    {
        public static string CreateBase64(SecureString password, string principal, uint kvno,
                                          int enctype, string salt, int iterations)
        {
            if (password == null || password.Length == 0) throw new ArgumentException("Password cannot be empty.");
            if (kvno == 0) throw new ArgumentException("AD did not supply a current key version.");
            if (enctype != 17 && enctype != 18) throw new ArgumentException("Only AES128/AES256 SHA1 keytabs are supported.");
            if (salt == null || iterations < 1 || iterations > 1000000) throw new ArgumentException("Invalid KDC string-to-key parameters.");
            string[] parts = principal.Split('@');
            if (parts.Length != 2 || parts[0].Length == 0 || parts[0].Contains("/") || parts[1].Length == 0)
                throw new ArgumentException("Expected a domain user principal in user@REALM form.");

            byte[] realmBytes = Encoding.UTF8.GetBytes(parts[1]), nameBytes = Encoding.UTF8.GetBytes(parts[0]);
            if (realmBytes.Length > ushort.MaxValue || nameBytes.Length > ushort.MaxValue)
                throw new ArgumentException("Keytab principal is too long.");
            int capacity = realmBytes.Length + nameBytes.Length + 64;
            IntPtr bstr = IntPtr.Zero;
            char[] chars = new char[password.Length];
            byte[] passwordBytes = null, baseKey = null, key = null, state = null, next = null, fileBytes = null;
            using (MemoryStream body = new MemoryStream(capacity))
            using (MemoryStream file = new MemoryStream(capacity + 6))
            try
            {
                bstr = Marshal.SecureStringToBSTR(password);
                for (int i = 0; i < chars.Length; i++)
                    chars[i] = (char)(Marshal.ReadInt16(bstr, i * 2) & 0xffff);
                passwordBytes = new UTF8Encoding(false, true).GetBytes(chars);
                Array.Clear(chars, 0, chars.Length);
                int keySize = enctype == 18 ? 32 : 16;
                baseKey = Pbkdf2(passwordBytes, Encoding.UTF8.GetBytes(salt), iterations, keySize);

                // RFC 3961 DK: AES encrypt n-fold("kerberos", 128), then each preceding block.
                state = new byte[] { 0x6b,0x65,0x72,0x62,0x65,0x72,0x6f,0x73,0x7b,0x9b,0x5b,0x2b,0x93,0x13,0x2b,0x93 };
                next = new byte[16];
                key = new byte[keySize];
                using (Aes aes = Aes.Create())
                {
                    aes.Mode = CipherMode.ECB;
                    aes.Padding = PaddingMode.None;
                    aes.Key = baseKey;
                    using (ICryptoTransform encryptor = aes.CreateEncryptor())
                    {
                        for (int offset = 0; offset < keySize; offset += 16)
                        {
                            encryptor.TransformBlock(state, 0, 16, next, 0);
                            Buffer.BlockCopy(next, 0, key, offset, 16);
                            Buffer.BlockCopy(next, 0, state, 0, 16);
                        }
                    }
                }

                // All keytab v2 integers are big-endian. One user component; realm is separate.
                WriteNumber(body, 1, 2);
                WriteOctets(body, realmBytes);
                WriteOctets(body, nameBytes);
                WriteNumber(body, 1, 4); // KRB5_NT_PRINCIPAL
                uint timestamp = checked((uint)(DateTime.UtcNow - new DateTime(1970, 1, 1)).TotalSeconds);
                WriteNumber(body, timestamp, 4);
                body.WriteByte((byte)(kvno & 255));
                WriteNumber(body, (uint)enctype, 2);
                WriteOctets(body, key);
                WriteNumber(body, kvno, 4); // Extended KVNO also supports versions above 255.
                WriteNumber(file, 0x0502, 2);
                WriteNumber(file, checked((uint)body.Length), 4);
                file.Write(body.GetBuffer(), 0, checked((int)body.Length));
                fileBytes = file.ToArray();
                return Convert.ToBase64String(fileBytes);
            }
            finally
            {
                if (bstr != IntPtr.Zero) Marshal.ZeroFreeBSTR(bstr);
                Array.Clear(chars, 0, chars.Length);
                Clear(passwordBytes); Clear(baseKey); Clear(key); Clear(state); Clear(next); Clear(fileBytes);
                Clear(body.GetBuffer()); Clear(file.GetBuffer());
            }
        }

        // PBKDF2-HMAC-SHA1, RFC 8018. Supports empty/short salts on .NET Framework,
        // where Rfc2898DeriveBytes requires an 8-byte salt. All buffers are explicitly cleared.
        private static byte[] Pbkdf2(byte[] password, byte[] salt, int iterations, int length)
        {
            byte[] result = new byte[length], input = new byte[salt.Length + 4], u = null, sum = null;
            bool complete = false;
            try
            {
                Buffer.BlockCopy(salt, 0, input, 0, salt.Length);
                using (HMACSHA1 hmac = new HMACSHA1(password))
                for (int block = 1, offset = 0; offset < length; block++, offset += 20)
                {
                    for (int i = 0; i < 4; i++) input[salt.Length + i] = (byte)((uint)block >> (24 - i * 8));
                    u = hmac.ComputeHash(input);
                    sum = (byte[])u.Clone();
                    for (int round = 1; round < iterations; round++)
                    {
                        byte[] next = hmac.ComputeHash(u);
                        Clear(u); u = next;
                        for (int i = 0; i < sum.Length; i++) sum[i] ^= u[i];
                    }
                    Buffer.BlockCopy(sum, 0, result, offset, Math.Min(20, length - offset));
                    Clear(u); Clear(sum);
                }
                complete = true;
                return result;
            }
            finally { Clear(input); Clear(u); Clear(sum); if (!complete) Clear(result); }
        }

        private static void Clear(byte[] bytes) { if (bytes != null) Array.Clear(bytes, 0, bytes.Length); }
        private static void WriteNumber(Stream stream, uint value, int count)
        {
            for (int i = count - 1; i >= 0; i--) stream.WriteByte((byte)((value >> (8 * i)) & 255));
        }
        private static void WriteOctets(Stream stream, byte[] bytes)
        {
            if (bytes.Length > ushort.MaxValue) throw new ArgumentException("Keytab field is too long.");
            WriteNumber(stream, (uint)bytes.Length, 2);
            stream.Write(bytes, 0, bytes.Length);
        }
    }
}
