using System.Diagnostics.Metrics;
using System.Text;
using Gravenward.Audit.Writing;
using Gravenward.Core;
using Gravenward.Gateway.Anchoring;
using Gravenward.Gateway.Tests.Support;
using OpenTelemetry.Exporter;

namespace Gravenward.Gateway.Tests.Anchoring;

// T15, ANC-3 on the wire: the real OTLP exporter sends an anchor over OTLP/HTTP (http/protobuf) to the logs path, with
// the event name gravenward.audit.anchor in the LogRecord event_name field, the body gravenward.audit.anchor as a
// string, severity INFO, seq as an integer and the other anchor attributes as strings, and the resource service.name
// gravenward. The request is read by walking the protobuf by hand, so the test needs no OTLP package of its own.
public sealed class AnchorWireTests
{
    // Field numbers of opentelemetry-proto, opentelemetry/proto/collector/logs/v1 and logs/v1, resource/v1, common/v1.
    private const int _requestResourceLogs = 1;
    private const int _resourceLogsResource = 1;
    private const int _resourceLogsScopeLogs = 2;
    private const int _resourceAttributes = 1;
    private const int _scopeLogsLogRecords = 2;
    private const int _logRecordSeverityNumber = 2;
    private const int _logRecordBody = 5;
    private const int _logRecordAttributes = 6;
    private const int _logRecordEventName = 12;
    private const int _keyValueKey = 1;
    private const int _keyValueValue = 2;
    private const int _anyValueString = 1;
    private const int _anyValueInt = 3;
    private const ulong _severityInfo = 9;

    private const int _varint = 0;
    private const int _lengthDelimited = 2;

    private static readonly TimeSpan _timeout = TimeSpan.FromSeconds(15);

    [Fact]
    public async Task AnchorGoesOverOtlpHttpWithTheEventNameTheBodyAndAnIntegerSeq()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var collector = await FakeOtlpCollector.StartAsync(cancellationToken);
        using var meter = new Meter(AnchorMetrics.MeterName);
        var metrics = new AnchorMetrics(meter);
        using var export = AnchorExport.CreateOtlp(collector.Endpoint, OtlpExportProtocol.HttpProtobuf, metrics);

        // A seq above 2^21, so that its varint takes several bytes.
        var anchor = new AuditSyncPoint(
            "0123456789abcdef0123456789abcdef", 3_000_000, new string('c', 64), "2026-12-01T10:00:00.123Z");
        Assert.True(export.Emit(anchor));
        Assert.True(export.ForceFlush(_timeout), "the anchor was not exported");
        var request = await collector.NextRequestAsync(_timeout, cancellationToken);

        Assert.Equal("POST", request.Method);
        Assert.Equal("/v1/logs", request.Path);
        Assert.Equal("application/x-protobuf", request.ContentType);
        var resourceLogs = Fields(Single(Fields(request.Body), _requestResourceLogs).Bytes);
        var resource = Attributes(Fields(Single(resourceLogs, _resourceLogsResource).Bytes), _resourceAttributes);
        Assert.Equal("gravenward", Text(resource["service.name"]));
        var scopeLogs = Fields(Single(resourceLogs, _resourceLogsScopeLogs).Bytes);
        var record = Fields(Single(scopeLogs, _scopeLogsLogRecords).Bytes);

        var eventName = Single(record, _logRecordEventName);
        Assert.Equal(_lengthDelimited, eventName.WireType);
        Assert.Equal(AnchorExport.EventName, Encoding.UTF8.GetString(eventName.Bytes.Span));
        Assert.Equal(_severityInfo, Single(record, _logRecordSeverityNumber).Varint);
        Assert.Equal("gravenward.audit.anchor", Text(Fields(Single(record, _logRecordBody).Bytes)));

        var attributes = Attributes(record, _logRecordAttributes);
        var seq = Assert.Single(attributes["seq"]);
        Assert.Equal(_anyValueInt, seq.Number);
        Assert.Equal(_varint, seq.WireType);
        Assert.Equal((ulong)anchor.Seq, seq.Varint);
        Assert.Equal(anchor.InstanceId, Text(attributes["instance_id"]));
        Assert.Equal(anchor.Hash, Text(attributes["hash"]));
        Assert.Equal(anchor.Timestamp, Text(attributes["ts"]));
        Assert.Equal(BuildInfo.Version, Text(attributes["gateway_version"]));
        Assert.Equal(0L, metrics.ExportFailures);
    }

    private static ProtoField Single(List<ProtoField> fields, int number) =>
        Assert.Single(fields, field => field.Number == number);

    // The KeyValue list in field number, by key, each value as the fields of its AnyValue.
    private static Dictionary<string, List<ProtoField>> Attributes(List<ProtoField> message, int number) =>
        message.Where(field => field.Number == number)
            .Select(field => Fields(field.Bytes))
            .ToDictionary(
                keyValue => Encoding.UTF8.GetString(Single(keyValue, _keyValueKey).Bytes.Span),
                keyValue => Fields(Single(keyValue, _keyValueValue).Bytes),
                StringComparer.Ordinal);

    private static string Text(List<ProtoField> anyValue)
    {
        var value = Assert.Single(anyValue);
        Assert.Equal(_anyValueString, value.Number);
        return Encoding.UTF8.GetString(value.Bytes.Span);
    }

    // The fields of one protobuf message, in order (protobuf wire format: a varint key of number << 3 | wire type).
    private static List<ProtoField> Fields(ReadOnlyMemory<byte> message)
    {
        var fields = new List<ProtoField>();
        var at = 0;
        while (at < message.Length)
        {
            var key = ReadVarint(message.Span, ref at);
            var number = (int)(key >> 3);
            var wireType = (int)(key & 7);
            switch (wireType)
            {
                case 0:
                    fields.Add(new ProtoField(number, wireType, ReadVarint(message.Span, ref at), default));
                    break;
                case 1:
                    fields.Add(new ProtoField(number, wireType, 0, message.Slice(at, 8)));
                    at += 8;
                    break;
                case 2:
                    var length = checked((int)ReadVarint(message.Span, ref at));
                    fields.Add(new ProtoField(number, wireType, 0, message.Slice(at, length)));
                    at += length;
                    break;
                case 5:
                    fields.Add(new ProtoField(number, wireType, 0, message.Slice(at, 4)));
                    at += 4;
                    break;
                default:
                    throw new InvalidDataException($"wire type {wireType} of field {number} is not one OTLP uses");
            }
        }

        return fields;
    }

    private static ulong ReadVarint(ReadOnlySpan<byte> bytes, ref int at)
    {
        var value = 0UL;
        for (var shift = 0; shift < 64; shift += 7)
        {
            var next = bytes[at++];
            value |= (ulong)(next & 0x7F) << shift;
            if ((next & 0x80) == 0)
            {
                return value;
            }
        }

        throw new InvalidDataException("a varint is longer than 10 bytes");
    }

    private readonly record struct ProtoField(int Number, int WireType, ulong Varint, ReadOnlyMemory<byte> Bytes);
}
