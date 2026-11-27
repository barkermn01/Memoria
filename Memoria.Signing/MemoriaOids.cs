namespace Memoria.Signing
{
    /// <summary>
    /// Private OID arc used by Memoria certificates.
    /// PLACEHOLDER: 1.3.6.1.4.1.99999 is NOT a registered Private Enterprise Number.
    /// It must be replaced with a registered arc before any production use.
    /// </summary>
    public static class MemoriaOids
    {
        public const string PlaceholderArc = "1.3.6.1.4.1.99999.1";

        /// <summary>X.509v3 extension carrying the schema marker "MemoriaCert=v1".</summary>
        public const string MemoriaCertExtension = PlaceholderArc + ".1";
        public const string SchemaMarker = "MemoriaCert=v1";

        /// <summary>Subject attributes for platform handles.</summary>
        public const string NexusHandle = PlaceholderArc + ".2.1";
        public const string GitHubHandle = PlaceholderArc + ".2.2";
        public const string DiscordHandle = PlaceholderArc + ".2.3";

        public const string SpcIndirectData = "1.3.6.1.4.1.311.2.1.4";
        public const string CodeSigningEku = "1.3.6.1.5.5.7.3.3";
    }
}
