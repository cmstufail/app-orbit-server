require( 'dotenv' ).config();
const express = require('express');
const { MongoClient, ServerApiVersion } = require('mongodb');
const cors = require('cors');

const app = express();
const port = process.env.PORT || 5000;

// --- Middleware ---
app.use(cors({
    origin: ['http://localhost:5173', 'https://deployed-app-url.com'],
    credentials: true,
}));
app.use(express.json());

// --- MongoDB Connection ---
const uri = `mongodb+srv://${process.env.DB_USER}:${process.env.DB_PASS}@cluster0.mnsgniq.mongodb.net/?retryWrites=true&w=majority&appName=Cluster0`;

const client = new MongoClient(uri, {
    serverApi: {
        version: ServerApiVersion.v1,
        strict: true,
        deprecationErrors: true,
    }
});

async function run() {
    try {
        // 1. Connect to the database and keep the connection open
        await client.connect();
        console.log("You successfully connected to MongoDB!");

        // 2. Define your database collections here
        // This makes them available for all your API routes
        const productCollection = client.db("appOrbitDB").collection("products");
        const userCollection = client.db("appOrbitDB").collection("users");
        // Add other collections as needed (reviews, coupons, etc.)


        // --- API Routes ---
        // All your API routes will go here, inside the run() function
        // Example route to get featured products:
        app.get('/api/products/featured', async (req, res) => {
            const featuredProducts = await productCollection.find({ isFeatured: true }).toArray();
            res.send(featuredProducts);
        });


        // --- Test Route ---
        app.get('/', (req, res) => {
            res.send('AppOrbit server is running!');
        });

        // --- Start the Server ---
        app.listen(port, () => {
            console.log(`AppOrbit server is listening on port ${port}`);
        });

    } catch (error) {
        // Log any errors that occur during the connection
        console.error("Failed to connect to MongoDB", error);
    }
    // 3. The `finally` block with `client.close()` has been removed.
    // The connection should not be closed while the server is running.
}

run().catch(console.dir);
