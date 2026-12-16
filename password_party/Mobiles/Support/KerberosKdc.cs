// Password-free AS-REQ probe for RFC 4120 PA-ETYPE-INFO2 (type 19).
// Deliberately limited to one domain user and one requested AES-SHA1 enctype.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace MobileKerberos
{
    public sealed class KeyInfo
    {
        public string Salt { get; internal set; }
        public int Iterations { get; internal set; }
    }

    public static class Kdc
    {
        public static KeyInfo Query(string server, string principal, int enctype, int port = 88)
        {
            byte[] request = BuildRequest(principal, enctype);
            using (TcpClient client = new TcpClient())
            {
                IAsyncResult connect = client.BeginConnect(server, port, null, null);
                using (connect.AsyncWaitHandle)
                {
                    if (!connect.AsyncWaitHandle.WaitOne(5000)) throw new IOException("Timed out connecting to the domain KDC.");
                    client.EndConnect(connect);
                }
                client.ReceiveTimeout = 5000;
                client.SendTimeout = 5000;
                using (NetworkStream stream = client.GetStream())
                {
                    byte[] length = Number((uint)request.Length);
                    stream.Write(length, 0, 4);
                    stream.Write(request, 0, request.Length);
                    int replyLength = checked((int)ReadNumber(ReadExactly(stream, 4)));
                    if (replyLength < 1 || replyLength > 1048576) throw new IOException("Invalid KDC response length.");
                    return ParseReply(ReadExactly(stream, replyLength), principal, enctype);
                }
            }
        }

        public static byte[] BuildRequest(string principal, int enctype)
        {
            string[] parts = principal.Split('@');
            if (parts.Length != 2 || parts[0].Length == 0 || parts[0].Contains("/") || parts[1].Length == 0)
                throw new ArgumentException("Expected user@REALM.");
            if (enctype != 17 && enctype != 18) throw new ArgumentException("Only AES128/AES256 SHA1 is supported.");
            byte[] nonce = new byte[4];
            using (RandomNumberGenerator random = RandomNumberGenerator.Create()) random.GetBytes(nonce);
            nonce[0] &= 0x7f;
            byte[] cname = Wrap(0x30, Field(0, Integer(1)), Field(1, Wrap(0x30, Text(parts[0]))));
            byte[] sname = Wrap(0x30, Field(0, Integer(2)), Field(1, Wrap(0x30, Text("krbtgt"), Text(parts[1]))));
            byte[] body = Wrap(0x30,
                Field(0, Wrap(0x03, new byte[5])), // KDCOptions: 32 zero bits, no unused bits.
                Field(1, cname), Field(2, Text(parts[1])), Field(3, sname),
                Field(5, Wrap(0x18, Encoding.ASCII.GetBytes(DateTime.UtcNow.AddHours(1).ToString("yyyyMMddHHmmss'Z'", CultureInfo.InvariantCulture)))),
                Field(7, Integer(ReadNumber(nonce))), Field(8, Wrap(0x30, Integer((uint)enctype))));
            return Wrap(0x6a, Wrap(0x30, Field(1, Integer(5)), Field(2, Integer(10)), Field(4, body)));
        }

        public static KeyInfo ParseReply(byte[] reply, string principal, int enctype)
        {
            Node error = Single(reply, 0x7e); // KRB-ERROR, not a ticket/authentication result.
            Node fields = Single(error.Data, 0x30);
            if (ReadNumber(Single(Required(fields, 0).Data, 0x02).Data) != 5 ||
                ReadNumber(Single(Required(fields, 1).Data, 0x02).Data) != 30)
                throw new IOException("Unexpected Kerberos protocol version/message type.");
            uint code = ReadNumber(Single(Required(fields, 6).Data, 0x02).Data);
            if (code != 25) throw new IOException("KDC did not return pre-authentication parameters (error " + code + ").");
            string realm = Encoding.UTF8.GetString(Single(Required(fields, 9).Data, 0x1b).Data);
            if (!String.Equals(realm, principal.Split('@')[1], StringComparison.OrdinalIgnoreCase))
                throw new IOException("KDC returned parameters for another realm.");
            Node methodData = Single(Single(Required(fields, 12).Data, 0x04).Data, 0x30);
            KeyInfo match = null;
            foreach (Node method in Children(methodData))
            {
                if (method.Tag != 0x30) throw new IOException("Invalid Kerberos method data.");
                if (ReadNumber(Single(Required(method, 1).Data, 0x02).Data) != 19) continue;
                Node entries = Single(Single(Required(method, 2).Data, 0x04).Data, 0x30);
                foreach (Node entry in Children(entries))
                {
                    if (entry.Tag != 0x30) throw new IOException("Invalid ETYPE-INFO2 entry.");
                    if (ReadNumber(Single(Required(entry, 0).Data, 0x02).Data) != enctype) continue;
                    if (match != null) throw new IOException("KDC returned ambiguous AES parameters.");
                    Node salt = Optional(entry, 1), parameters = Optional(entry, 2);
                    // An omitted salt explicitly selects Kerberos's default, not an AD naming guess.
                    string[] parts = principal.Split('@');
                    string saltText = salt == null ? parts[1] + parts[0] :
                        new UTF8Encoding(false, true).GetString(Single(salt.Data, 0x1b).Data);
                    uint iterations = 4096; // RFC 3962 default when the KDC omits s2kparams.
                    if (parameters != null)
                    {
                        byte[] bytes = Single(parameters.Data, 0x04).Data;
                        if (bytes.Length != 4) throw new IOException("Invalid KDC iteration parameters.");
                        iterations = ReadNumber(bytes);
                    }
                    if (iterations == 0 || iterations > 1000000) throw new IOException("KDC iteration count exceeds the supported bound (1..1000000).");
                    match = new KeyInfo { Salt = saltText, Iterations = (int)iterations };
                }
            }
            if (match == null) throw new IOException("KDC did not advertise the requested AES enctype in ETYPE-INFO2.");
            return match;
        }

        // Minimal, bounded DER reader/writer for the structures above. No password/key data enters it.
        private sealed class Node { public byte Tag; public byte[] Data; }
        private static IEnumerable<Node> Children(Node parent)
        {
            int offset = 0;
            while (offset < parent.Data.Length) yield return Read(parent.Data, ref offset);
        }
        private static Node Single(byte[] data, byte tag)
        {
            int offset = 0;
            Node node = Read(data, ref offset);
            if (node.Tag != tag || offset != data.Length) throw new IOException("Unexpected Kerberos DER structure.");
            return node;
        }
        private static Node Optional(Node parent, int field)
        {
            Node match = null;
            foreach (Node node in Children(parent))
                if (node.Tag == 0xa0 + field)
                {
                    if (match != null) throw new IOException("Duplicate Kerberos field.");
                    match = node;
                }
            return match;
        }
        private static Node Required(Node parent, int field)
        {
            Node match = Optional(parent, field);
            if (match == null) throw new IOException("Missing Kerberos field " + field + ".");
            return match;
        }
        private static Node Read(byte[] data, ref int offset)
        {
            if (offset > data.Length - 2) throw new IOException("Truncated Kerberos DER header.");
            byte tag = data[offset++];
            int size = data[offset++];
            if ((size & 128) != 0)
            {
                int count = size & 127;
                if (count < 1 || count > 4 || count > data.Length - offset) throw new IOException("Invalid Kerberos DER length.");
                uint length = 0;
                for (int i = 0; i < count; i++) length = (length << 8) | data[offset++];
                if (length > 1048576) throw new IOException("Oversized Kerberos DER value.");
                size = (int)length;
            }
            if (size > data.Length - offset) throw new IOException("Truncated Kerberos DER value.");
            byte[] value = new byte[size];
            Buffer.BlockCopy(data, offset, value, 0, size);
            offset += size;
            return new Node { Tag = tag, Data = value };
        }
        private static byte[] Wrap(byte tag, params byte[][] values)
        {
            using (MemoryStream stream = new MemoryStream())
            {
                int length = 0;
                foreach (byte[] value in values) length = checked(length + value.Length);
                stream.WriteByte(tag);
                if (length < 128) stream.WriteByte((byte)length);
                else
                {
                    byte[] bytes = Number((uint)length);
                    int start = 0;
                    while (bytes[start] == 0) start++;
                    stream.WriteByte((byte)(128 + 4 - start));
                    stream.Write(bytes, start, 4 - start);
                }
                foreach (byte[] value in values) stream.Write(value, 0, value.Length);
                return stream.ToArray();
            }
        }
        private static byte[] Field(int field, byte[] value) { return Wrap((byte)(0xa0 + field), value); }
        private static byte[] Text(string value) { return Wrap(0x1b, Encoding.UTF8.GetBytes(value)); }
        private static byte[] Integer(uint value)
        {
            byte[] bytes = Number(value);
            int start = 0;
            while (start < 3 && bytes[start] == 0 && bytes[start + 1] < 128) start++;
            byte[] integer = new byte[4 - start];
            Buffer.BlockCopy(bytes, start, integer, 0, integer.Length);
            return Wrap(0x02, integer);
        }
        private static byte[] Number(uint value)
        {
            return new byte[] { (byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value };
        }
        private static uint ReadNumber(byte[] bytes)
        {
            if (bytes.Length < 1 || bytes.Length > 4) throw new IOException("Invalid Kerberos integer.");
            uint value = 0;
            foreach (byte b in bytes) value = (value << 8) | b;
            return value;
        }
        private static byte[] ReadExactly(Stream stream, int count)
        {
            byte[] bytes = new byte[count];
            int offset = 0;
            while (offset < count)
            {
                int read = stream.Read(bytes, offset, count - offset);
                if (read == 0) throw new IOException("Truncated KDC TCP response.");
                offset += read;
            }
            return bytes;
        }
    }
}
