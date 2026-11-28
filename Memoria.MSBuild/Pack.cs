// Signing (NEEDS_SIGNING) is switched on by the Production configuration in Memoria.MSBuild.csproj; Debug and Release never sign.

using Microsoft.Build.Framework;
using Microsoft.Build.Utilities;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;

// ReSharper disable UnusedMember.Global
// ReSharper disable UnusedAutoPropertyAccessor.Global

namespace Memoria.MSBuild
{
    public class Pack : ITask
    {
        public IBuildEngine BuildEngine { get; set; }
        public ITaskHost HostObject { get; set; }

        [Required]
        public String SolutionDir { get; set; }

        [Required]
        public String TargetPath { get; set; }

        [Required]
        public String TargetDir { get; set; }

        [Required]
        public String TargetName { get; set; }

        public Boolean IncludeSpecialEffectPlugin { get; set; }

        private readonly TaskLoggingHelper _log;

        public Pack()
        {
            _log = new TaskLoggingHelper(this);
        }

        private List<String> signPaths = new List<String>();
        private class PackFileOperationArgs
        {
            public string File;
            public string TargetRelativePath;
            public GZipStream Output;
            public BinaryWriter Bw;
            public Dictionary<string, ushort> PathMap;
        }
        private class PackedFileLogEntry
        {
            public string TargetRelativePath;
            public DateTime LastWriteTimeUtc;
        }
        private List<PackFileOperationArgs> packFileOperations = new List<PackFileOperationArgs>();

        private const string SignatureThumbprint = "6a4b8703f734159aab70a7fccd38cd2575bb81bf";
        private const Int64 PackedDataMagic = 0x004149524F4D454D; // MEMORIA\0
        private const Int32 PackedDataFooterSize = 3 * sizeof(Int64);

        // Third-party files signed through a Windows security catalog rather than an embedded signature.
        // HasEmbeddedSignature cannot see those, and signing them would change their hash so it no longer matches the publisher's catalog.
        private static readonly HashSet<String> CatalogSignedFiles = new HashSet<String>(StringComparer.OrdinalIgnoreCase)
        {
            "XAudio2_9.dll", // Microsoft
        };

        /// <summary>
        /// True when the PE already has an Authenticode signature embedded (non-empty IMAGE_DIRECTORY_ENTRY_SECURITY),
        /// e.g. Microsoft or Json.NET binaries. signtool would replace that signature, so those files are left as they are.
        /// </summary>
        private static Boolean HasEmbeddedSignature(String path)
        {
            using (FileStream fs = File.OpenRead(path))
            using (BinaryReader br = new BinaryReader(fs))
            {
                Int64 securityEntry = GetSecurityDirectoryEntryOffset(fs);
                if (securityEntry < 0)
                    return false;
                fs.Position = securityEntry;
                UInt32 certOffset = br.ReadUInt32();
                UInt32 certSize = br.ReadUInt32();
                return certOffset != 0 && certSize != 0;
            }
        }

        public Boolean Execute()
        {
            String specialEffectPluginPath = Path.Combine(TargetDir, DeploymentFileSet.SpecialEffectPlugin.SourceRelativePath);
            if (IncludeSpecialEffectPlugin && !File.Exists(specialEffectPluginPath))
            {
                _log.LogError("The requested FF9SpecialEffectPlugin NativeAOT library was not found: {0}", specialEffectPluginPath);
                return false;
            }

            if (BuildEnvironment.IsDebug)
                Debugger.Launch();

            Stopwatch sw = Stopwatch.StartNew();
            using (FileStream executableFile = File.Open(TargetPath, FileMode.Open, FileAccess.ReadWrite))
            {
                RemovePackedData(executableFile);
                Int64 compressedDataPosition = executableFile.Length;
                Int64 uncompressedDataSize = 0;
                executableFile.Position = compressedDataPosition;

                using (GZipStream compressStream = new GZipStream(executableFile, CompressionMode.Compress, true))
                using (BinaryWriter bw = new BinaryWriter(compressStream))
                {
                    Dictionary<String, UInt16> pathMap = new Dictionary<String, UInt16>(capacity: 400);
                    foreach (DeploymentFileDefinition file in DeploymentFileSet.Files)
                    {
                        AddPackDefinition(file, compressStream, bw, pathMap, ref uncompressedDataSize);
                    }
                    if (IncludeSpecialEffectPlugin)
                    {
                        AddPackDefinition(DeploymentFileSet.SpecialEffectPlugin, compressStream, bw, pathMap, ref uncompressedDataSize);
                    }
#if NEEDS_SIGNING
                    StartSigning();
#endif
                    StartPacking(ref uncompressedDataSize);
                    bw.Flush();
                    Int64 compressedDataSize = executableFile.Position - compressedDataPosition;
                    Double compressionRation = (Double)compressedDataSize / uncompressedDataSize;
                    sw.Stop();


                    _log.LogMessage(MessageImportance.High, "{0}Packed [{1}]:{0}Uncompressed size: {2}{0}Compressed size: {3}{0}Compression ration: {4}{0}Time: {5}{0}", Environment.NewLine, TargetName, uncompressedDataSize, compressedDataSize, compressionRation, sw.Elapsed);
                }

                using (BinaryWriter bw = new BinaryWriter(executableFile))
                {
                    bw.Write(PackedDataMagic);
                    bw.Write(uncompressedDataSize);
                    bw.Write(compressedDataPosition);
                }
            }
#if NEEDS_SIGNING
            Process process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = "signtool.exe",
                    Arguments = "sign /d \"Memoria Patcher for Modding FF9\" /td SHA256 /fd SHA256 /sha1 "+SignatureThumbprint+" /tr http://timestamp.digicert.com "+TargetPath,
                    UseShellExecute = true,
                    CreateNoWindow = false
                },
                EnableRaisingEvents = true,
            };
            process.OutputDataReceived += (sender, e) =>
            {
                if (!String.IsNullOrEmpty(e.Data))
                    _log.LogMessage(e.Data);
            };
            process.ErrorDataReceived += (sender, e) =>
            {
                if (!String.IsNullOrEmpty(e.Data))
                    _log.LogError(e.Data);
            };
            process.Exited += (sender, e) =>
            {
                if (process.ExitCode != 0)
                    _log.LogError("signtool.exe failed with exit code " + process.ExitCode);
                else
                    _log.LogMessage("signtool.exe completed successfully.");
            };
            process.Start();
            process.WaitForExit();
#endif
            return true;
        }

        private static void RemovePackedData(FileStream executableFile)
        {
            // A previously signed build ends with [trailer][0-7 bytes signtool padding][certificate table], not with the trailer.
            // Drop that signature first (the exe is re-signed after packing), so the old payload below can be found and removed.
            Int64 executableSize = RemoveAuthenticodeSignature(executableFile);
            using (BinaryReader reader = new BinaryReader(executableFile, Encoding.UTF8, true))
            {
                // Incremental builds can keep the already packed executable. Follow all old
                // footers so files bloated by earlier builds are restored to the original host.
                Int32 signaturePadding = executableSize != executableFile.Length ? 7 : 0; // only right after a removed signature
                while (executableSize >= PackedDataFooterSize)
                {
                    Int64 footerPosition = -1;
                    for (Int32 padding = 0; padding <= signaturePadding && executableSize - PackedDataFooterSize - padding >= 0; padding++)
                    {
                        executableFile.Position = executableSize - PackedDataFooterSize - padding;
                        if (reader.ReadInt64() == PackedDataMagic)
                        {
                            footerPosition = executableFile.Position - sizeof(Int64);
                            break;
                        }
                    }
                    signaturePadding = 0;
                    if (footerPosition < 0)
                    {
                        break;
                    }

                    Int64 uncompressedDataSize = reader.ReadInt64();
                    Int64 compressedDataPosition = reader.ReadInt64();
                    if (uncompressedDataSize < 0 || compressedDataPosition <= 0 || compressedDataPosition > footerPosition - 3)
                    {
                        throw new InvalidDataException("Invalid existing Memoria payload footer.");
                    }

                    executableFile.Position = compressedDataPosition;
                    if (reader.ReadByte() != 0x1F || reader.ReadByte() != 0x8B || reader.ReadByte() != 0x08)
                    {
                        throw new InvalidDataException("Invalid existing Memoria payload gzip header.");
                    }

                    executableSize = compressedDataPosition;
                }
            }

            executableFile.SetLength(executableSize);
        }

        /// <summary>
        /// If the PE ends with an Authenticode certificate table (left by signing a previous build), clears the
        /// IMAGE_DIRECTORY_ENTRY_SECURITY entry and returns the file length without that table. Otherwise returns the file length.
        /// The file itself is only truncated later by <see cref="RemovePackedData"/>.
        /// </summary>
        private static Int64 RemoveAuthenticodeSignature(FileStream executableFile)
        {
            Int64 securityEntry = GetSecurityDirectoryEntryOffset(executableFile);
            if (securityEntry < 0)
                return executableFile.Length;
            using (BinaryReader reader = new BinaryReader(executableFile, Encoding.UTF8, true))
            using (BinaryWriter writer = new BinaryWriter(executableFile, Encoding.UTF8, true))
            {
                executableFile.Position = securityEntry;
                UInt32 certOffset = reader.ReadUInt32();
                UInt32 certSize = reader.ReadUInt32();
                if (certOffset == 0 || certSize == 0 || (Int64)certOffset + certSize != executableFile.Length)
                    return executableFile.Length;
                executableFile.Position = securityEntry;
                writer.Write((UInt64)0);
                writer.Flush();
                return certOffset;
            }
        }

        /// <summary>File offset of the IMAGE_DIRECTORY_ENTRY_SECURITY data directory entry, or -1 if the file is not a PE.</summary>
        private static Int64 GetSecurityDirectoryEntryOffset(FileStream fs)
        {
            using (BinaryReader br = new BinaryReader(fs, Encoding.UTF8, true))
            {
                fs.Position = 0;
                if (fs.Length < 0x40 || br.ReadUInt16() != 0x5A4D) // MZ
                    return -1;
                fs.Position = 0x3C;
                UInt32 pe = br.ReadUInt32(); // e_lfanew
                if (pe == 0 || (Int64)pe + 24 + 2 > fs.Length)
                    return -1;
                fs.Position = pe;
                if (br.ReadUInt32() != 0x00004550) // PE\0\0
                    return -1;
                // File positions are Int64 (FileStream.Seek / Length); widening before adding avoids 32-bit wrap-around.
                Int64 optionalHeader = (Int64)pe + 24;
                fs.Position = optionalHeader;
                UInt16 optionalMagic = br.ReadUInt16();
                Int64 dataDirectories;
                if (optionalMagic == 0x20B) // PE32+
                    dataDirectories = optionalHeader + 112;
                else if (optionalMagic == 0x10B) // PE32
                    dataDirectories = optionalHeader + 96;
                else
                    return -1;
                Int64 entry = dataDirectories + 4 * 8;
                return entry + 8 <= fs.Length ? entry : -1;
            }
        }

        private void AddPackOptionalFile(String sourceFileRelativePath, String targetFileRelativePath, GZipStream output, BinaryWriter bw, Dictionary<String, UInt16> pathMap, ref Int64 uncompressedDataSize)
        {
            String sourceFilePath = Path.GetFullPath(Path.Combine(TargetDir, sourceFileRelativePath));
            FileInfo sourceFile = new FileInfo(sourceFilePath);
            if (!sourceFile.Exists)
                return;

            PrepairPackFile(sourceFile.FullName, targetFileRelativePath, output, bw, pathMap, ref uncompressedDataSize);
        }

        private void AddPackDefinition(DeploymentFileDefinition file, GZipStream output, BinaryWriter bw, Dictionary<String, UInt16> pathMap, ref Int64 uncompressedDataSize)
        {
            switch (file.Kind)
            {
                case DeploymentItemKind.Folder:
                    AddPackFolder(file.SourceRelativePath, file.TargetRelativePath, output, bw, pathMap, ref uncompressedDataSize);
                    break;
                case DeploymentItemKind.ManagedDll:
                    AddPackManagedDll(file.SourceRelativePath, file.TargetRelativePath, output, bw, pathMap, ref uncompressedDataSize);
                    break;
                case DeploymentItemKind.File:
                case DeploymentItemKind.InitialFile:
                    AddPackOptionalFile(file.SourceRelativePath, file.TargetRelativePath, output, bw, pathMap, ref uncompressedDataSize);
                    break;
                default:
                    throw new ArgumentOutOfRangeException();
            }
        }

        private void AddPackManagedDll(String sourceFileRelativePath, String targetFileRelativePath, GZipStream output, BinaryWriter bw, Dictionary<String, UInt16> pathMap, ref Int64 uncompressedDataSize)
        {
            AddPackOptionalFile(sourceFileRelativePath, targetFileRelativePath, output, bw, pathMap, ref uncompressedDataSize);
            AddPackOptionalFile(sourceFileRelativePath + ".mdb", targetFileRelativePath + ".mdb", output, bw, pathMap, ref uncompressedDataSize);
        }

        private void AddPackDLLs(String sourceFolderRelativePath, String targetFolderRelativePath, GZipStream output, BinaryWriter bw, Dictionary<String, UInt16> pathMap, ref Int64 uncompressedDataSize)
        {
            String sourceDirectoryPath = Path.GetFullPath(Path.Combine(TargetDir, sourceFolderRelativePath));
            DirectoryInfo sourceDirectory = new DirectoryInfo(sourceDirectoryPath);
            Int32 sourceDirectoryPathLength = GetSourceDirectoryPathLength(sourceDirectoryPath);
            foreach (FileInfo mdbFile in sourceDirectory.EnumerateFiles("*.dll.mdb", SearchOption.TopDirectoryOnly))
            {
                FileInfo dllFile = new FileInfo(Path.ChangeExtension(mdbFile.FullName, null));
                if (dllFile.Exists)
                {
                    AddPackFile(dllFile.FullName, sourceDirectoryPathLength, targetFolderRelativePath, output, bw, pathMap, ref uncompressedDataSize);
                    AddPackFile(mdbFile.FullName, sourceDirectoryPathLength, targetFolderRelativePath, output, bw, pathMap, ref uncompressedDataSize);
                }
            }
        }

        private static Int32 GetSourceDirectoryPathLength(String sourceDirectoryPath)
        {
            Int32 sourceDirectoryPathLength = sourceDirectoryPath.Length;
            if (sourceDirectoryPath[sourceDirectoryPath.Length - 1] != Path.DirectorySeparatorChar)
                sourceDirectoryPathLength++;
            return sourceDirectoryPathLength;
        }

        private void AddPackFolder(String sourceFolderRelativePath, String targetFolderRelativePath, GZipStream output, BinaryWriter bw, Dictionary<String, UInt16> pathMap, ref Int64 uncompressedDataSize)
        {
            String sourceDirectoryPath = Path.GetFullPath(Path.Combine(TargetDir, sourceFolderRelativePath));
            DirectoryInfo sourceDirectory = new DirectoryInfo(sourceDirectoryPath);
            Int32 sourceDirectoryPathLength = GetSourceDirectoryPathLength(sourceDirectoryPath);
            foreach (FileInfo file in sourceDirectory.EnumerateFiles("*", SearchOption.AllDirectories))
            {
                AddPackFile(file.FullName, sourceDirectoryPathLength, targetFolderRelativePath, output, bw, pathMap, ref uncompressedDataSize);
            }
        }

        private void AddPackFile(String file, Int32 sourceDirectoryPathLength, String targetFolderRelativePath, GZipStream output, BinaryWriter bw, Dictionary<String, UInt16> pathMap, ref Int64 uncompressedDataSize)
        {

            String sourceRelativePath = file.Substring(sourceDirectoryPathLength);
            String targetRelativePath = Path.Combine(targetFolderRelativePath, sourceRelativePath);
            PrepairPackFile(file, targetRelativePath, output, bw, pathMap, ref uncompressedDataSize);
        }

        private void PrepairPackFile(string file, String targetRelativePath, GZipStream output, BinaryWriter bw, Dictionary<String, UInt16> pathMap, ref Int64 uncompressedDataSize)
        {
            FileInfo fileInfo = new FileInfo(file);
            if (
                fileInfo.Extension.Equals(".exe", StringComparison.OrdinalIgnoreCase)
                ||
                fileInfo.Extension.Equals(".dll", StringComparison.OrdinalIgnoreCase)
            )
            {
                if (CatalogSignedFiles.Contains(fileInfo.Name))
                    _log.LogMessage(MessageImportance.High, "Not signing [{0}]: signed by its publisher through a Windows catalog.", fileInfo.Name);
                else if (HasEmbeddedSignature(fileInfo.FullName))
                    _log.LogMessage(MessageImportance.High, "Not signing [{0}]: already carries its publisher's signature.", fileInfo.Name);
                else if (!signPaths.Contains(fileInfo.FullName))
                    signPaths.Add(fileInfo.FullName);
            }

            packFileOperations.Add(new PackFileOperationArgs
            {
                File = file,
                TargetRelativePath = targetRelativePath,
                Output = output,
                Bw = bw,
                PathMap = pathMap
            });
        }

        private DateTime PackFile(string filePath, String targetRelativePath, GZipStream output, BinaryWriter bw, Dictionary<String, UInt16> pathMap, ref Int64 uncompressedDataSize)
        {
            FileInfo file = new FileInfo(filePath);
            String[] targetPathParts = targetRelativePath.Split(Path.DirectorySeparatorChar);

            UInt32 fileSize = checked((UInt32)file.Length);
            bw.Write(fileSize);
            bw.Write(file.LastWriteTimeUtc.Ticks);
            bw.Write(checked((Byte)targetPathParts.Length));
            foreach (String part in targetPathParts)
            {
                if (pathMap.TryGetValue(part, out UInt16 code))
                {
                    bw.Write(code);
                }
                else
                {
                    code = (UInt16)pathMap.Count;
                    pathMap.Add(part, code);
                    code |= (1 << 15);
                    bw.Write(code);

                    Byte[] bytes = Encoding.UTF8.GetBytes(part);
                    bw.Write(checked((Byte)bytes.Length));
                    bw.Write(bytes);
                }
            }

            using (FileStream inputFile = File.OpenRead(file.FullName))
                inputFile.CopyTo(output);

            uncompressedDataSize += fileSize;
            return file.LastWriteTimeUtc;
        }

        private void StartSigning()
        {
            List<string> arguments = ("sign /d \"Memoria Patcher for Modding FF9\" /td SHA256 /fd SHA256 /sha1 "+SignatureThumbprint+" /tr http://timestamp.digicert.com").Split(' ').ToList();
            if (signPaths.Count == 0)
                return;
            foreach (String path in signPaths)
            {
                arguments.Add("\"" + path + "\"");
            }
            Process process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = "signtool.exe",
                    Arguments = String.Join(" ", arguments),
                    UseShellExecute = true,
                    CreateNoWindow = false
                },
                EnableRaisingEvents = true,
            };
            process.OutputDataReceived += (sender, e) =>
            {
                if (!String.IsNullOrEmpty(e.Data))
                    _log.LogMessage(e.Data);
            };
            process.ErrorDataReceived += (sender, e) =>
            {
                if (!String.IsNullOrEmpty(e.Data))
                    _log.LogError(e.Data);
            };
            process.Exited += (sender, e) =>
            {
                if (process.ExitCode != 0)
                    _log.LogError("signtool.exe failed with exit code " + process.ExitCode);
                else
                    _log.LogMessage("signtool.exe completed successfully.");
            };
            process.Start();
            process.WaitForExit();
        }

        private void StartPacking(ref Int64 uncompressedDataSize)
        {
            List<PackedFileLogEntry> packedFiles = new List<PackedFileLogEntry>(packFileOperations.Count);
            foreach (var args in packFileOperations)
            {
                try
                {
                    DateTime lastWriteTimeUtc = PackFile(args.File, args.TargetRelativePath, args.Output, args.Bw, args.PathMap, ref uncompressedDataSize);
                    packedFiles.Add(new PackedFileLogEntry
                    {
                        TargetRelativePath = args.TargetRelativePath,
                        LastWriteTimeUtc = lastWriteTimeUtc
                    });
                }
                catch (Exception ex)
                {
                    _log.LogError("Failed to pack file [{0}] as [{1}]: {2}", args.File, args.TargetRelativePath, ex.Message);
                    throw;
                }
            }

            LogPackedFiles(packedFiles);
        }

        private void LogPackedFiles(List<PackedFileLogEntry> packedFiles)
        {
            Dictionary<String, PackedFileLogEntry> filesByPath = new Dictionary<String, PackedFileLogEntry>(StringComparer.OrdinalIgnoreCase);
            foreach (PackedFileLogEntry entry in packedFiles)
            {
                if (!filesByPath.TryGetValue(entry.TargetRelativePath, out PackedFileLogEntry existingEntry) || entry.LastWriteTimeUtc < existingEntry.LastWriteTimeUtc)
                    filesByPath[entry.TargetRelativePath] = entry;
            }

            HashSet<String> loggedPaths = new HashSet<String>(StringComparer.OrdinalIgnoreCase);

            foreach (PackedFileLogEntry entry in packedFiles)
            {
                if (!loggedPaths.Add(entry.TargetRelativePath))
                    continue;

                PackedFileLogEntry loggedEntry = filesByPath[entry.TargetRelativePath];
                String displayedPath = loggedEntry.TargetRelativePath;
                DateTime displayedTime = loggedEntry.LastWriteTimeUtc;
                if (TryGetPlatformPath(entry.TargetRelativePath, out String platform, out String relativePath))
                {
                    String otherPlatform = platform.Equals("x64", StringComparison.OrdinalIgnoreCase) ? "x86" : "x64";
                    String otherPath = Path.Combine(otherPlatform, relativePath);
                    if (filesByPath.TryGetValue(otherPath, out PackedFileLogEntry otherEntry))
                    {
                        loggedPaths.Add(otherPath);
                        displayedPath = "(x64|x86)" + Path.DirectorySeparatorChar + relativePath;
                        if (otherEntry.LastWriteTimeUtc < displayedTime)
                            displayedTime = otherEntry.LastWriteTimeUtc;
                    }
                }

                _log.LogMessage(MessageImportance.Low, "{0}  ({1:yyyy-MM-dd HH:mm:ss})", displayedPath, displayedTime);
            }
        }

        private static Boolean TryGetPlatformPath(String path, out String platform, out String relativePath)
        {
            Int32 separatorIndex = path.IndexOf(Path.DirectorySeparatorChar);
            if (separatorIndex > 0)
            {
                platform = path.Substring(0, separatorIndex);
                if (platform.Equals("x64", StringComparison.OrdinalIgnoreCase) || platform.Equals("x86", StringComparison.OrdinalIgnoreCase))
                {
                    relativePath = path.Substring(separatorIndex + 1);
                    return true;
                }
            }

            platform = null;
            relativePath = null;
            return false;
        }
    }
}
