using System;
using System.Collections.Generic;

namespace SignalGate.Oss;

/// <summary>
/// The input of both <see cref="Client.CheckAsync"/> and <see cref="Client.Log"/>:
/// one request of an end user at one step of your funnel. It checks nothing
/// itself: the client validates and encodes it when it is sent.
/// </summary>
/// <remarks>
/// <para><see cref="UserId"/>, <see cref="Ip"/> and <see cref="Method"/> are
/// required (null or empty is a missing member). The server bounds the user
/// id and the method to 128 characters and validates the IP; the client sends
/// them unchanged. Pass the client IP your framework derives from its
/// trusted-proxy setting (for ASP.NET Core, the forwarded-headers middleware
/// configured with your known proxies), never a connection's own address
/// read behind a proxy.</para>
/// <para>The timestamp is optional: null means now, taken when the check is
/// called or the log enqueues the event (a retried log resends the same
/// value). A <see cref="DateTimeOffset"/>, or a <see cref="DateTime"/> whose
/// <see cref="DateTime.Kind"/> is Utc or Local, is sent as UTC RFC 3339 with
/// milliseconds; a <see cref="string"/> is sent as given (the server validates
/// it). A <see cref="DateTime"/> of kind Unspecified, an empty string or a
/// value of another type cannot be sent.</para>
/// <para>The envelope is the opaque <c>sgo1.…</c> string from the browser
/// collector, forwarded verbatim; leave it null or empty when the collector
/// could not run (the server then answers envelope_error
/// <c>ENVELOPE_MISSING</c>). One longer than the server accepts (48 KiB as
/// the JSON body carries it, escapes included) is replaced by a fixed
/// oversized envelope, which the server answers as an invalid envelope; the
/// first replacement is logged at WARN.</para>
/// <para>The custom object is optional JSON of your own (the server takes at
/// most 16 keys and 1 KiB): null is left out and an empty one is sent as
/// <c>{}</c>. Its values are null, <see cref="string"/>, <see cref="bool"/>,
/// an integer type (<see cref="int"/>, <see cref="long"/>, <see cref="ulong"/>,
/// <see cref="Int128"/>, <see cref="System.Numerics.BigInteger"/> and the
/// others), <see cref="decimal"/>, a finite <see cref="double"/> or
/// <see cref="float"/>, a <see cref="System.Text.Json.JsonElement"/>, a list
/// (an array or any <see cref="System.Collections.IList"/>) or a dictionary
/// with string keys. It is encoded when the call is made, so it may be reused
/// or changed as soon as the call returns. Integers keep every digit, and a
/// float is written with the shortest digits that read back as the same
/// value.</para>
/// </remarks>
public sealed class Event
{
    /// <summary>An event with its three required members.</summary>
    /// <param name="userId">Your id of the end user.</param>
    /// <param name="ip">The end user's IP address, from your framework's trusted-proxy setting.</param>
    /// <param name="method">The funnel step, for example <c>signup</c>.</param>
    public Event(string userId, string ip, string method)
    {
        UserId = userId;
        Ip = ip;
        Method = method;
    }

    /// <summary>Your id of the end user, as given.</summary>
    public string UserId { get; init; }

    /// <summary>The end user's IP address, as given.</summary>
    public string Ip { get; init; }

    /// <summary>The funnel step, as given.</summary>
    public string Method { get; init; }

    /// <summary>
    /// The time of the request: a <see cref="DateTimeOffset"/>, a
    /// <see cref="DateTime"/> of kind Utc or Local, an RFC 3339
    /// <see cref="string"/> sent as given, or null for now.
    /// </summary>
    public object? Timestamp { get; init; }

    /// <summary>The collector's <c>sgo1.…</c> envelope; null or empty leaves it out.</summary>
    public string? Envelope { get; init; }

    /// <summary>Your custom JSON object, read when the event is sent; null leaves it out.</summary>
    public IReadOnlyDictionary<string, object?>? Custom { get; init; }

    /// <summary>Names the type only: an event's values are never printed by the client.</summary>
    /// <returns>The text.</returns>
    public override string ToString() => "Event";
}
