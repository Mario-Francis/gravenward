using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Gravenward.Audit.Canonical;
using Gravenward.Audit.Writing;
using Gravenward.ChainRewrite;

// Usage: Gravenward.ChainRewrite <audit-folder> <seq> <member> <json-value>
// TST-5, section 10.1: sets one top-level member of the entry at seq to the JSON value, then recomputes that entry's
// hash and the prev_hash and hash of every later entry, across the folder's log files, with the writer's own hash
// rules (section 7.3), as an editor who knows them would. The chain then checks out (VER-2), and only anchors at or
// after seq show the change (VER-3). The folder is changed in place: scripts/tamper-test.sh runs it on a copy.
// Exit codes: 0 rewritten, 1 the folder cannot be rewritten, 2 usage.
if (args.Length != 4)
{
    Console.Error.WriteLine("usage: Gravenward.ChainRewrite <audit-folder> <seq> <member> <json-value>");
    return 2;
}

if (!long.TryParse(args[1], NumberStyles.None, CultureInfo.InvariantCulture, out var seq))
{
    Console.Error.WriteLine("seq must be a whole number");
    return 2;
}

var member = args[2];
if (member is AuditFields.Seq or AuditFields.InstanceId or AuditFields.PrevHash or AuditFields.Hash)
{
    Console.Error.WriteLine($"{member} is one of the chain's own members, which this tool does not set");
    return 2;
}

JsonNode? value;
try
{
    value = JsonNode.Parse(args[3]);
}
catch (JsonException)
{
    value = null;
}

if (value is null)
{
    Console.Error.WriteLine("json-value must be JSON other than null");
    return 2;
}

try
{
    var result = ChainRewriter.Rewrite(args[0], seq, member, value);
    Console.WriteLine(string.Create(
        CultureInfo.InvariantCulture,
        $"rewrote seq {seq} to {result.LastSeq}: {result.Entries} entries in {result.Files} files"));
    return 0;
}
catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException
    or CanonicalJsonException)
{
    Console.Error.WriteLine(ex.Message);
    return 1;
}
