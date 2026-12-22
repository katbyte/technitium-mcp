# The Go client

`sdk/technitium` is a Go client for the Technitium API with no knowledge of MCP. [pandorest](https://github.com/katbyte/pandorest) generates it from an API document this repository writes from Technitium's own and from the server's source (see [api-defs/README.md](../api-defs/README.md)), with a method for each of the 139 calls. To talk to a Technitium server from Go, take it and ignore the rest:

```go
import (
	"github.com/katbyte/pandorest/client"
	"github.com/katbyte/technitium-mcp/sdk/technitium"
)

c, err := technitium.New("http://nas:5380", os.Getenv("TECHNITIUM_TOKEN"))
zones, err := client.Record(c.ListZones(ctx))
```

A few files are written by hand beside the generated ones, for what the API leaves to the caller. Records of every type are written from one line, as a zone file writes them:

```go
data, err := technitium.ParseValue("HTTPS", "1 . alpn=h2,h3")
options, err := technitium.NewRecord{Zone: "example.com", Name: "www.example.com", Type: "HTTPS", TTL: 300, Data: data}.Options()
added, err := client.Record(c.AddRecord(ctx, options))
```

Every call's options can also be set from text by the name the server knows each by: `options, err = options.With("ttl", "3600")`, and `Names` lists those names.

A time the server gives is a Go time, and its "never" reads as zero.

A text option the server clears when it is sent empty, such as a group's description, is held by pointer: nil leaves it as it is, and `new("")` clears it.

A read is asked for again when the connection dropped or a gateway in front of the server could not reach it; a write is sent once. A call is given two minutes: the server sends nothing of an answer until the call is done, and a server joining a cluster or a backup being restored takes as long as there is to do. A redirect is refused rather than followed, since following one turns a write into a read with nothing in it. Nothing is logged unless the client is handed a logger with `client.WithLog`, and then every request and answer is traced with the token, passwords and keys blanked.

What the document gets wrong or leaves out, found by running against real servers, is written down in [api-defs/README.md](../api-defs/README.md).
