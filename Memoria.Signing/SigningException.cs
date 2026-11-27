using System;

namespace Memoria.Signing
{
    public sealed class SigningException : Exception
    {
        public SigningException(string message) : base(message) { }
        public SigningException(string message, Exception inner) : base(message, inner) { }
    }
}
