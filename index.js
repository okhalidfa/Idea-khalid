const dns = require("dns");
dns.setServers(["8.8.8.8", "1.1.1.1"]);

const express = require("express");
const dotenv = require("dotenv");

dotenv.config();
const cors = require("cors");

const { createRemoteJWKSet, jwtVerify } = require("jose-cjs");

const app = express();
const PORT = process.env.PORT || 5000;

app.use(cors());
app.use(express.json());

const { MongoClient, ServerApiVersion, ObjectId } = require("mongodb");
const uri = process.env.MONGODB_URI;

const client = new MongoClient(uri, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  },
});

// NOTE: In a serverless environment (Vercel) a fresh function invocation can
// arrive before an async connection/setup finishes. We keep a single
// connection promise and every route awaits it before touching the DB, so
// routes are always registered immediately (no 404s) and requests simply
// wait for the DB connection instead of racing it.
let dbReadyPromise = null;
function getDb() {
  if (!dbReadyPromise) {
    dbReadyPromise = client
      .db("admin")
      .command({ ping: 1 })
      .then(() => {
        console.log("Pinged your deployment. You successfully connected to MongoDB!");
        return client.db("ideavault");
      })
      .catch((err) => {
        // Reset so the next request can retry instead of being stuck forever
        dbReadyPromise = null;
        throw err;
      });
  }
  return dbReadyPromise;
}

const JWKS = createRemoteJWKSet(new URL(`${process.env.CLIENT_URL}/api/auth/jwks`));

const verifyToken = async (req, res, next) => {
  const authHeader = req?.headers.authorization;
  if (!authHeader) {
    return res.status(401).json({ message: "Unauthorized" });
  }
  const token = authHeader.split(" ")[1];
  if (!token) {
    return res.status(401).json({ message: "Unauthorized" });
  }

  try {
    const { payload } = await jwtVerify(token, JWKS);
    req.decoded = payload;
    next();
  } catch (error) {
    return res.status(403).json({ message: "Forbidden" });
  }
};

app.get("/", (req, res) => {
  res.send("Server is running fine!");
});

app.get("/ideas", async (req, res) => {
  try {
    const db = await getDb();
    const ideaCollection = db.collection("ideas");
    const { search, category, limit, startDate, endDate } = req.query;
    const query = {};

    if (search) {
      query.title = { $regex: search, $options: "i" };
    }

    if (category) {
      query.category = category;
    }

    if (startDate || endDate) {
      query.createdAt = {};
      if (startDate) query.createdAt.$gte = new Date(startDate);
      if (endDate) query.createdAt.$lte = new Date(endDate);
    }

    let cursor = ideaCollection.find(query).sort({ createdAt: -1 });
    if (limit) cursor = cursor.limit(Number(limit));

    const result = await cursor.toArray();
    res.json(result);
  } catch (error) {
    console.error("GET /ideas error:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.get("/ideas/trending", async (req, res) => {
  try {
    const db = await getDb();
    const ideaCollection = db.collection("ideas");
    const result = await ideaCollection
      .find()
      .sort({ createdAt: -1 })
      .limit(6)
      .toArray();
    res.json(result);
  } catch (error) {
    console.error("GET /ideas/trending error:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.get("/ideas/mine/:email", verifyToken, async (req, res) => {
  try {
    const db = await getDb();
    const ideaCollection = db.collection("ideas");
    const { email } = req.params;
    const result = await ideaCollection
      .find({ authorEmail: email })
      .sort({ createdAt: -1 })
      .toArray();
    res.json(result);
  } catch (error) {
    console.error("GET /ideas/mine/:email error:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.get("/ideas/:id", verifyToken, async (req, res) => {
  try {
    const db = await getDb();
    const ideaCollection = db.collection("ideas");
    const { id } = req.params;
    const result = await ideaCollection.findOne({ _id: new ObjectId(id) });
    res.json(result);
  } catch (error) {
    console.error("GET /ideas/:id error:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.post("/ideas", verifyToken, async (req, res) => {
  try {
    const db = await getDb();
    const ideaCollection = db.collection("ideas");
    const ideaData = req.body;
    ideaData.createdAt = new Date();
    const result = await ideaCollection.insertOne(ideaData);
    res.json(result);
  } catch (error) {
    console.error("POST /ideas error:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.patch("/ideas/:id", verifyToken, async (req, res) => {
  try {
    const db = await getDb();
    const ideaCollection = db.collection("ideas");
    const { id } = req.params;
    const updatedData = req.body;

    const result = await ideaCollection.updateOne(
      { _id: new ObjectId(id) },
      { $set: updatedData },
    );
    res.json(result);
  } catch (error) {
    console.error("PATCH /ideas/:id error:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.delete("/ideas/:id", verifyToken, async (req, res) => {
  try {
    const db = await getDb();
    const ideaCollection = db.collection("ideas");
    const { id } = req.params;
    const result = await ideaCollection.deleteOne({ _id: new ObjectId(id) });
    res.json(result);
  } catch (error) {
    console.error("DELETE /ideas/:id error:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.get("/comments/:ideaId", verifyToken, async (req, res) => {
  try {
    const db = await getDb();
    const commentCollection = db.collection("comments");
    const { ideaId } = req.params;
    const result = await commentCollection
      .find({ ideaId: ideaId })
      .sort({ createdAt: -1 })
      .toArray();
    res.json(result);
  } catch (error) {
    console.error("GET /comments/:ideaId error:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.post("/comments", verifyToken, async (req, res) => {
  try {
    const db = await getDb();
    const commentCollection = db.collection("comments");
    const commentData = req.body;
    commentData.createdAt = new Date();
    const result = await commentCollection.insertOne(commentData);
    res.json(result);
  } catch (error) {
    console.error("POST /comments error:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.patch("/comments/:id", verifyToken, async (req, res) => {
  try {
    const db = await getDb();
    const commentCollection = db.collection("comments");
    const { id } = req.params;
    const { text } = req.body;

    const result = await commentCollection.updateOne(
      { _id: new ObjectId(id) },
      { $set: { text } },
    );

    res.json(result);
  } catch (error) {
    console.error("PATCH /comments/:id error:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.delete("/comments/:id", verifyToken, async (req, res) => {
  try {
    const db = await getDb();
    const commentCollection = db.collection("comments");
    const { id } = req.params;
    const result = await commentCollection.deleteOne({
      _id: new ObjectId(id),
    });
    res.json(result);
  } catch (error) {
    console.error("DELETE /comments/:id error:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

app.get("/interactions/:email", verifyToken, async (req, res) => {
  try {
    const db = await getDb();
    const commentCollection = db.collection("comments");
    const { email } = req.params;
    const result = await commentCollection
      .find({ userEmail: email })
      .sort({ createdAt: -1 })
      .toArray();
    res.json(result);
  } catch (error) {
    console.error("GET /interactions/:email error:", error);
    res.status(500).json({ message: "Internal server error" });
  }
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
  });
}

module.exports = app;
