/**
 * Add one object for every real file you want the core benchmark to process.
 *
 * source is a local file path. name is the report label. format is optional:
 * - when supplied, it is used as the explicit format label;
 * - otherwise the Rust runner inspects the file header for a known signature;
 * - if the header is not recognized, the file extension is used as a fallback.
 *
 * Prefer forward slashes on Windows, for example:
 * D:/Benchmark Files/video-10gb.mp4
 *
 * Example entry:
 * {
 *   source: "D:/Benchmark Files/video-10gb.mp4",
 *   name: "10 GB MP4 sample",
 *   format: "mp4", // Optional.
 * }
 *
 * The Python orchestrator reads this flat TypeScript configuration without
 * requiring Node.js or a TypeScript runtime. Keep source/name/format as
 * ordinary quoted string properties.
 */

interface SourceFile {
  source: string;
  name: string;
  format?: string;
}

export const BENCHMARK_FILES: SourceFile[] = [
  {
    name: "5GB File",
    source: "D:/[DUMP]/COMP_MajikSignature_Trailer.mov",
  },
  {
    name: "2GB File",
    source: "C:/PROJECT FILES/Majikah/Marketing and Promo/Majik Signature/Hero Trailer/Majikah_MajikSignature_HeroTrailer_v2_4k.mov",
  },
  {
    name: "150 MB",
    source: "C:/PROJECT FILES/Majikah/Marketing and Promo/Majik Signature/Reels/1_TrailerCuts/COMP_MajikSignature_Reel_1_UniversalFileSigning.mov"
  }
] as const;
