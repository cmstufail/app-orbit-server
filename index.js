require( 'dotenv' ).config();
const express = require( 'express' );
const cors = require( 'cors' );
const mongoose = require( 'mongoose' );
const jwt = require( 'jsonwebtoken' );
const stripe = require( 'stripe' )( process.env.STRIPE_SECRET_KEY );
const cookieParser = require( 'cookie-parser' );


// -- User Model --
const userSchema = new mongoose.Schema( {
  uid: { type: String, required: true, unique: true, trim: true },
  email: { type: String, required: true, unique: true, trim: true, lowercase: true },
  name: { type: String, required: true, trim: true },
  photoURL: { type: String, default: 'https://i.ibb.co/L936N1j/male-avatar-profile-picture-vector.jpg' },
  role: { type: String, enum: [ 'user', 'moderator', 'admin' ], default: 'user', required: true },
  membershipStatus: { type: String, enum: [ 'none', 'subscribed', 'premium' ], default: 'none', required: true },
  membershipExpiry: { type: Date, default: null },
}, { timestamps: true } );
const User = mongoose.model( 'User', userSchema );
console.log( "User Model loaded." );

// -- Product Model --
const productSchema = new mongoose.Schema( {
  name: { type: String, required: true, trim: true },
  image: { type: String, required: true },
  description: { type: String, required: true },
  tags: { type: [ String ], default: [] },
  upvotes: { type: Number, default: 0 },
  status: { type: String, enum: [ 'pending', 'accepted', 'rejected' ], default: 'pending' },
  isFeatured: { type: Boolean, default: false },
  isReported: { type: Boolean, default: false },
  reportCount: { type: Number, default: 0 },
  upvotedBy: { type: [ String ], default: [] },
  owner: {
    id: { type: String, required: true },
    name: { type: String, required: true },
    email: { type: String, required: true }
  },
  externalLink: { type: String, trim: true },
  reviewCount: { type: Number, default: 0 },
  averageRating: { type: Number, default: 0 },
}, { timestamps: true } );
const Product = mongoose.model( 'Product', productSchema );
console.log( "Product Model loaded." );

//  -- Review Model --
const reviewSchema = new mongoose.Schema( {
  productId: { type: mongoose.Schema.Types.ObjectId, ref: 'Product', required: true },
  reviewerEmail: { type: String, required: true, trim: true },
  reviewerName: { type: String, required: true, trim: true },
  reviewerImage: { type: String, default: '' },
  rating: { type: Number, required: true, min: 1, max: 5 },
  reviewDescription: { type: String, required: true, trim: true },
}, { timestamps: true } );
const Review = mongoose.model( 'Review', reviewSchema );
console.log( "Review Model loaded." );

// -- Coupon Model --
const couponSchema = new mongoose.Schema( {
  couponCode: { type: String, required: true, unique: true, trim: true, uppercase: true },
  discountAmount: { type: Number, required: true, min: 0 },
  expiryDate: { type: Date, required: true },
  couponDescription: { type: String, required: true, trim: true },
}, { timestamps: true } );
couponSchema.methods.isValid = function () { return this.expiryDate > new Date(); };
const Coupon = mongoose.model( 'Coupon', couponSchema );
console.log( "Coupon Model loaded." );

// -- Payment Model--
const paymentSchema = new mongoose.Schema( {
  transactionId: { type: String, required: true, unique: true, trim: true },
  userEmail: { type: String, required: true, trim: true },
  userName: { type: String, required: true, trim: true },
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  amount: { type: Number, required: true, min: 0 },
  currency: { type: String, required: true, default: 'usd', trim: true },
  paymentFor: { type: String, required: true, enum: [ 'membership_subscription' ] },
  membershipPlan: { planName: { type: String }, planId: { type: String } },
  couponCodeUsed: { type: String, default: null },
  couponDiscount: { type: Number, default: 0 },
  stripeCustomerId: { type: String, trim: true, default: null },
  stripePaymentIntentId: { type: String, trim: true, default: null },
  status: { type: String, enum: [ 'pending', 'succeeded', 'failed', 'refunded' ], default: 'pending' },
}, { timestamps: true } );
const Payment = mongoose.model( 'Payment', paymentSchema );
console.log( "Payment Model loaded." );


// -- Middleware Functions --

// Middleware: verifyToken)
const verifyToken = async ( req, res, next ) => {
  const authorization = req.headers.authorization;

  if ( !authorization ) {
    console.error( "verifyToken: No Authorization header provided. Unauthorized access." );
    return res.status( 401 ).send( { message: 'Unauthorized access: No token in header' } );
  }
  const token = authorization.split( ' ' )[ 1 ];

  jwt.verify( token, process.env.JWT_SECRET, ( err, decoded ) => {
    if ( err ) {
      console.error( "verifyToken: Token verification failed (jwt.verify):", err );
      return res.status( 401 ).send( { message: 'Unauthorized access: Invalid token' } );
    }
    req.decoded = decoded;
    console.log( "verifyToken: Token verified. Decoded Payload:", { uid: decoded.uid, email: decoded.email, role: decoded.role } );
    next();
  } );
};
console.log( "verifyToken middleware loaded." );

// Middleware: verifyUser
const verifyUser = async ( req, res, next ) => {
  console.log( "--- verifyUser Middleware Started ---" );
  if ( !req.decoded || !req.decoded.email || !req.decoded.uid || !req.decoded.role ) {
    console.error( "verifyUser: req.decoded is incomplete or missing. Blocking." );
    return res.status( 401 ).send( { message: 'Unauthorized access: Incomplete JWT payload' } );
  }
  const email = req.decoded.email;
  const uid = req.decoded.uid;
  const role = req.decoded.role;
  console.log( "verifyUser: Decoded email from JWT:", email );
  console.log( "verifyUser: Decoded UID from JWT:", uid );
  console.log( "verifyUser: Decoded Role from JWT:", role );

  if ( role !== 'user' ) {
    console.warn( `verifyUser: Blocking user ${ email } (UID: ${ uid }) with role '${ role }' because role is not 'user'.` );
    return res.status( 403 ).send( { message: 'Forbidden access: Not a normal user' } );
  }
  console.log( `verifyUser: User ${ email } (Role: ${ role }, UID: ${ uid }) is authorized.` );
  console.log( "--- verifyUser Middleware Passed ---" );
  next();
};
console.log( "verifyUser middleware loaded." );

// Middleware: verifyModerator
const verifyModerator = async ( req, res, next ) => {
  if ( !req.decoded || !req.decoded.role ) { return res.status( 401 ).send( { message: 'Unauthorized access: JWT not decoded or role missing' } ); }
  const role = req.decoded.role;
  if ( role !== 'moderator' && role !== 'admin' ) {
    return res.status( 403 ).send( { message: 'Forbidden access: Not a moderator or admin' } );
  }
  next();
};
console.log( "verifyModerator middleware loaded." );

// Middleware: verifyAdmin
const verifyAdmin = async ( req, res, next ) => {
  if ( !req.decoded || !req.decoded.role ) { return res.status( 401 ).send( { message: 'Unauthorized access: JWT not decoded or role missing' } ); }
  const role = req.decoded.role;
  if ( role !== 'admin' ) {
    return res.status( 403 ).send( { message: 'Forbidden access: Not an admin' } );
  }
  next();
};
console.log( "verifyAdmin middleware loaded." );


// Middleware chains for roles)
const adminAuth = [ verifyToken, verifyAdmin ];
const moderatorAuth = [ verifyToken, verifyModerator ];
const userAuth = [ verifyToken, verifyUser ];


// --- Express App Initialization ---
const app = express();
const port = process.env.PORT || 5000;


// --- Middleware ---
app.use( cors( {
  origin: [
    'http://localhost:5173',
    'https://my-deployed-app-url.com',
  ],
  credentials: true,
} ) );
app.use( express.json() );
app.use( cookieParser() );


// --- Database Connection with Mongoose ---
mongoose.connect( process.env.MONGO_URI )
  .then( ( m ) => {
    console.log( "You successfully connected to MongoDB!" );
    console.log( "CONNECTED TO DATABASE:", m.connections[ 0 ].name );
    console.log( "SERVER STARTUP: JWT_SECRET loaded (first 5 chars):", process.env.JWT_SECRET ? process.env.JWT_SECRET.substring( 0, 5 ) + '...' : 'NOT LOADED' );
    console.log( "SERVER STARTUP: NODE_ENV:", process.env.NODE_ENV );
  } )
  .catch( err => console.error( "Failed to connect to MongoDB", err ) );


// --- API Routes ---

// Route for Firebase Login Success / JWT Issuance (Auth Route)

// POST /api/auth/jwt
app.post( '/api/auth/jwt', async ( req, res ) => {

  const firebaseUid = req.body.uid;
  const userEmail = req.body.email;
  const userName = req.body.name;
  const userPhoto = req.body.photo;

  if ( !firebaseUid || !userEmail ) {
    return res.status( 400 ).send( { message: 'User UID and Email are required.' } );
  }

  try {
    let user = await User.findOne( { uid: firebaseUid } );
    if ( !user ) { user = await User.findOne( { email: userEmail } ); }

    if ( !user ) {
      console.log( `authRoute.js - /jwt: Creating new user in DB: ${ userEmail }` );
      user = new User( {
        uid: firebaseUid, email: userEmail, name: userName || 'Anonymous User',
        photoURL: userPhoto || 'https://i.ibb.co/L936N1j/male-avatar-profile-picture-vector.jpg',
        role: 'user',
        membershipStatus: 'none'
      } );
      await user.save();
    } else {
      console.log( `authRoute.js - /jwt: User found in DB (${ userEmail }). Updating profile.` );
      user.name = userName || user.name;
      user.photoURL = userPhoto || user.photoURL;
      await user.save();
    }

    const customJwtPayload = {
      email: user.email,
      uid: user.uid,
      role: user.role,
      membershipStatus: user.membershipStatus
    };
    const customToken = jwt.sign( customJwtPayload, process.env.JWT_SECRET, { expiresIn: '7d' } );

    // token HTTP-only 
    res.cookie( 'token', customToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'Lax',
      maxAge: 7 * 24 * 60 * 60 * 1000
    } ).status( 200 ).json( { message: 'JWT token set in cookie', user: user, token: customToken } );

  } catch ( error ) {
    console.error( "Error in /api/auth/jwt endpoint (catch block):", error );
    if ( error.code === 11000 ) { return res.status( 409 ).json( { message: `User with email ${ req.body.email } already exists.` } ); }
    res.status( 500 ).json( { message: 'Internal server error processing authentication', error: error.message } );
  }
} );


// --- Product Routes ---

// General GET for all products
app.get( '/api/products', async ( req, res ) => {
  const page = parseInt( req.query.page ) || 1;
  const limit = parseInt( req.query.limit ) || 6;
  const skip = ( page - 1 ) * limit;
  const searchTag = req.query.search;
  let query = { status: 'accepted' };
  if ( searchTag ) { query.tags = { $regex: searchTag, $options: 'i' }; }
  try {
    const products = await Product.find( query )
      .skip( skip ).limit( limit ).sort( { createdAt: -1 } );
    const totalProducts = await Product.countDocuments( query );
    res.status( 200 ).json( { products, totalProducts, totalPages: Math.ceil( totalProducts / limit ), currentPage: page } );
  } catch ( error ) {
    console.error( "productRoutes.js - /: Error fetching all products:", error );
    res.status( 500 ).json( { message: 'Server error fetching products', error: error.message } );
  }
} );

// Specific GET routes
app.get( '/api/products/featured', async ( req, res ) => {
  console.log( "productRoutes.js - /featured: Attempting to fetch products with query: { isFeatured: true, status: 'accepted' }" );
  try {
    const featuredProducts = await Product.find( { isFeatured: true, status: 'accepted' } )
      .sort( { createdAt: -1 } ).limit( 4 );
    console.log( "productRoutes.js - /featured: Featured Products Query Result:", featuredProducts );
    console.log( "productRoutes.js - /featured: Featured Products Count:", featuredProducts.length );
    res.status( 200 ).json( featuredProducts );
  } catch ( error ) {
    console.error( "productRoutes.js - /featured: Error fetching featured products:", error );
    res.status( 500 ).json( { message: 'Error fetching featured products', error: error.message } );
  }
} );

app.get( '/api/products/trending', async ( req, res ) => {
  try {
    const trendingProducts = await Product.find( { status: 'accepted' } )
      .sort( { upvotes: -1 } ).limit( 6 );
    res.status( 200 ).json( trendingProducts );
  } catch ( error ) {
    console.error( "productRoutes.js - /trending: Error fetching trending products:", error );
    res.status( 500 ).json( { message: 'Server error fetching trending products', error: error.message } );
  }
} );


// Specific POST/PATCH/DELETE routes
app.post( '/api/products/add-product', verifyToken, verifyUser, async ( req, res ) => {
  const { name, image, description, tags, upvotes, externalLink, owner } = req.body;
  console.log( "productRoutes.js - /add-product: Incoming req.body:", req.body );
  if ( !req.decoded || req.decoded.uid !== owner.id ) { return res.status( 403 ).json( { message: 'Forbidden: Owner ID mismatch with authenticated user.' } ); }
  try {
    const user = await User.findOne( { uid: req.decoded.uid } );
    if ( !user ) { return res.status( 404 ).json( { message: 'User not found in database.' } ); }
    if ( user.membershipStatus === 'none' ) {
      const userProductCount = await Product.countDocuments( { 'owner.id': user.uid } );
      if ( userProductCount >= 1 ) { return res.status( 403 ).json( { message: 'As a non-subscriber, you can only add 1 product. Please subscribe for unlimited additions.' } ); }
    }
    const newProduct = new Product( { name, image, description, tags: tags || [], upvotes: upvotes || 0, owner: { id: owner.id, name: owner.name, email: owner.email }, status: 'pending', isFeatured: false, isReported: false, reportCount: 0, upvotedBy: [] } );
    console.log( "productRoutes.js - /add-product: Product object before saving:", newProduct );
    const savedProduct = await newProduct.save();
    res.status( 201 ).json( { message: 'Product added successfully for review!', product: savedProduct } );
  } catch ( error ) {
    console.error( "productRoutes.js - /add-product: Error in catch block:", error );
    if ( error.name === 'ValidationError' ) { return res.status( 400 ).json( { message: 'Product validation failed', errors: error.message } ); }
    res.status( 500 ).json( { message: 'Server error adding product', error: error.message } );
  }
} );

//  Specific user product list
app.get( '/api/products/my-products/:email', verifyToken, async ( req, res ) => {
  const userEmail = req.params.email;
  if ( req.decoded.email !== userEmail ) { return res.status( 403 ).send( { message: 'Forbidden access: Cannot view other users\' products' } ); }
  try {
    const userProducts = await Product.find( { 'owner.email': userEmail } ).sort( { createdAt: -1 } );
    res.status( 200 ).json( userProducts );
  } catch ( error ) {
    console.error( "productRoutes.js - /my-products: Error fetching user's products:", error );
    res.status( 500 ).json( { message: 'Server error fetching user products', error: error.message } );
  }
} );

// Specific report action
app.post( '/api/products/:id/report', verifyToken, async ( req, res ) => {
  const productId = req.params.id;
  const reporterUid = req.decoded.uid;
  const { reason } = req.body;
  try {
    const product = await Product.findById( productId );
    if ( !product ) { return res.status( 404 ).json( { message: 'Product not found.' } ); }
    product.isReported = true; product.reportCount = ( product.reportCount || 0 ) + 1;
    await product.save();
    res.status( 200 ).json( { message: 'Product reported successfully. It will be reviewed by moderators.', product } );
  } catch ( error ) {
    console.error( "productRoutes.js - /:id/report: Error reporting product:", error );
    res.status( 500 ).json( { message: 'Server error reporting product', error: error.message } );
  }
} );

// --- Review Routes ---
// Get reviews for a specific product
app.get( '/api/reviews/product/:productId', async ( req, res ) => {
  const productId = req.params.productId;
  console.log( `Backend /api/reviews/product/:productId: Request for reviews of product ID: ${ productId }` );
  try {
    if ( !mongoose.Types.ObjectId.isValid( productId ) ) {
      console.warn( `Backend /api/reviews/product/:productId: Invalid Product ID format: ${ productId }` );
      return res.status( 400 ).json( { message: 'Invalid Product ID format.' } );
    }
    const reviews = await Review.find( { productId: productId } ).sort( { createdAt: -1 } );
    console.log( `Backend /api/reviews/product/:productId: Returning ${ reviews.length } reviews.` );
    res.status( 200 ).json( reviews );
  } catch ( error ) {
    console.error( "Backend /api/reviews/product/:productId: Error fetching reviews:", error );
    res.status( 500 ).json( { message: 'Server error fetching reviews', error: error.message } );
  }
} );

// Add a new review
app.post( '/api/reviews', verifyToken, async ( req, res ) => {
  const { productId, rating, reviewDescription } = req.body;
  const reviewerEmail = req.decoded.email;
  const reviewerName = req.decoded.name;
  const reviewerImage = req.decoded.photoURL;

  // Basic validation
  if ( !productId || !rating || !reviewDescription ) {
    return res.status( 400 ).json( { message: 'Product ID, rating, and description are required.' } );
  }
  if ( rating < 1 || rating > 5 ) {
    return res.status( 400 ).json( { message: 'Rating must be between 1 and 5.' } );
  }
  // Validate productId format
  if ( !mongoose.Types.ObjectId.isValid( productId ) ) {
    return res.status( 400 ).json( { message: 'Invalid Product ID format.' } );
  }

  try {
    // Check if user already reviewed
    const existingReview = await Review.findOne( { productId, reviewerEmail } );
    if ( existingReview ) {
      return res.status( 409 ).json( { message: 'You have already reviewed this product.' } );
    }

    const newReview = new Review( {
      productId,
      reviewerEmail,
      reviewerName,
      reviewerImage: reviewerImage || 'https://i.ibb.co/L936N1j/male-avatar-profile-picture-vector.jpg',
      rating,
      reviewDescription
    } );
    const savedReview = await newReview.save();

    // Update Product's reviewCount and averageRating
    const product = await Product.findById( productId );
    if ( product ) {
      const totalRating = ( product.averageRating * product.reviewCount ) + rating;
      product.reviewCount += 1;
      product.averageRating = totalRating / product.reviewCount;
      await product.save();
    }

    res.status( 201 ).json( { message: 'Review added successfully!', review: savedReview } );
  } catch ( error ) {
    console.error( "Backend /api/reviews: Error adding review:", error );
    res.status( 500 ).json( { message: 'Server error adding review', error: error.message } );
  }
} );



// --- Moderator Specific Routes

app.get( '/api/products/review-queue', moderatorAuth, async ( req, res ) => {
  console.log( "productRoutes.js - /review-queue: Attempting to fetch products for review queue." );
  try {
    const productsToReview = await Product.find( { status: 'pending' } ).sort( { createdAt: 1 } );
    res.status( 200 ).json( productsToReview );
  } catch ( error ) {
    console.error( "productRoutes.js - /review-queue: Error fetching products for review queue:", error );
    res.status( 500 ).send( { message: 'Server error fetching review queue' } );
  }
} );

app.get( '/api/products/reported', moderatorAuth, async ( req, res ) => {
  console.log( "productRoutes.js - /reported: Attempting to fetch reported products." );
  try {
    const reportedProducts = await Product.find( { isReported: true } ).sort( { reportCount: -1, createdAt: -1 } );
    console.log( "productRoutes.js - /reported: Reported Products Query Result:", reportedProducts );
    res.status( 200 ).json( reportedProducts );
  } catch ( error ) {
    console.error( "productRoutes.js - /reported: Error fetching reported products:", error );
    res.status( 500 ).send( { message: 'Server error fetching reported products', error: error.message } );
  }
} );

app.patch( '/api/products/:id/mark-featured', moderatorAuth, async ( req, res ) => {
  console.log( `productRoutes.js - /:id/mark-featured: Request to mark product ${ req.params.id } as featured.` );
  try {
    const productId = req.params.id;
    const updatedProduct = await Product.findByIdAndUpdate( productId, { $set: { isFeatured: true } }, { new: true } );
    if ( !updatedProduct ) { return res.status( 404 ).send( { message: 'Product not found.' } ); }
    res.status( 200 ).json( { message: 'Product marked as featured', product: updatedProduct } );
  } catch ( error ) {
    console.error( "productRoutes.js - /:id/mark-featured: Error marking product as featured:", error );
    res.status( 500 ).json( { message: 'Server error marking product as featured' } );
  }
} );

app.patch( '/api/products/:id/accept', moderatorAuth, async ( req, res ) => {
  console.log( `productRoutes.js - /:id/accept: Request to accept product ${ req.params.id }.` );
  try {
    const productId = req.params.id;
    const updatedProduct = await Product.findByIdAndUpdate( productId, { $set: { status: 'accepted' } }, { new: true } );
    if ( !updatedProduct ) { return res.status( 404 ).send( { message: 'Product not found.' } ); }
    res.status( 200 ).json( { message: 'Product status changed to accepted', product: updatedProduct } );
  } catch ( error ) {
    console.error( "productRoutes.js - /:id/accept: Error accepting product:", error );
    res.status( 500 ).json( { message: 'Server error accepting product' } );
  }
} );

app.patch( '/api/products/:id/reject', moderatorAuth, async ( req, res ) => {
  console.log( `productRoutes.js - /:id/reject: Request to reject product ${ req.params.id }.` );
  try {
    const productId = req.params.id;
    const updatedProduct = await Product.findByIdAndUpdate( productId, { $set: { status: 'rejected' } }, { new: true } );
    if ( !updatedProduct ) { return res.status( 404 ).send( { message: 'Product not found.' } ); }
    res.status( 200 ).json( { message: 'Product status changed to rejected', product: updatedProduct } );
  } catch ( error ) {
    console.error( "productRoutes.js - /:id/reject: Error rejecting product:", error );
    res.status( 500 ).json( { message: 'Server error rejecting product' } );
  }
} );


app.get( '/api/products/:id', async ( req, res ) => {
  try {
    const product = await Product.findById( req.params.id );
    if ( !product ) { return res.status( 404 ).json( { message: 'Product not found.' } ); }
    res.status( 200 ).json( product );
  } catch ( error ) {
    console.error( "productRoutes.js - /:id: Error fetching product details:", error );
    res.status( 500 ).json( { message: 'Server error fetching product details', error: error.message } );
  }
} );


app.get( '/api/products/review-queue', moderatorAuth, async ( req, res ) => {
  console.log( "productRoutes.js - /review-queue: Attempting to fetch products for review queue." );
  try {
    const productsToReview = await Product.find( { status: 'pending' } ).sort( { createdAt: 1 } );
    console.log( "productRoutes.js - /review-queue: Review Queue Query Result:", productsToReview );
    console.log( "productRoutes.js - /review-queue: Review Queue Count:", productsToReview.length );
    res.status( 200 ).json( productsToReview );
  } catch ( error ) {
    console.error( "productRoutes.js - /review-queue: Error fetching products for review queue:", error );
    res.status( 500 ).send( { message: 'Server error fetching review queue' } );
  }
} );

app.get( '/api/products/reported', moderatorAuth, async ( req, res ) => {
  console.log( "productRoutes.js - /reported: Attempting to fetch reported products." );
  try {
    const reportedProducts = await Product.find( { isReported: true } ).sort( { reportCount: -1, createdAt: -1 } );
    console.log( "productRoutes.js - /reported: Reported Products Query Result:", reportedProducts );
    console.log( "productRoutes.js - /reported: Reported Products Count:", reportedProducts.length );
    res.status( 200 ).json( reportedProducts );
  } catch ( error ) {
    console.error( "productRoutes.js - /reported: Error fetching reported products:", error );
    res.status( 500 ).send( { message: 'Server error fetching reported products' } );
  }
} );

app.patch( '/api/products/:id/mark-featured', moderatorAuth, async ( req, res ) => {
  console.log( `productRoutes.js - /:id/mark-featured: Request to mark product ${ req.params.id } as featured.` );
  try {
    const productId = req.params.id;
    const updatedProduct = await Product.findByIdAndUpdate(
      productId,
      { $set: { isFeatured: true } },
      { new: true }
    );
    if ( !updatedProduct ) { return res.status( 404 ).send( { message: 'Product not found.' } ); }
    console.log( `productRoutes.js - /:id/mark-featured: Product ${ productId } marked as featured.` );
    res.status( 200 ).json( { message: 'Product marked as featured', product: updatedProduct } );
  } catch ( error ) {
    console.error( "productRoutes.js - /:id/mark-featured: Error marking product as featured:", error );
    res.status( 500 ).json( { message: 'Server error marking product as featured' } );
  }
} );

app.patch( '/api/products/:id/accept', moderatorAuth, async ( req, res ) => {
  console.log( `productRoutes.js - /:id/accept: Request to accept product ${ req.params.id }.` );
  try {
    const productId = req.params.id;
    const updatedProduct = await Product.findByIdAndUpdate(
      productId,
      { $set: { status: 'accepted' } },
      { new: true }
    );
    if ( !updatedProduct ) { return res.status( 404 ).send( { message: 'Product not found.' } ); }
    console.log( `productRoutes.js - /:id/accept: Product ${ productId } status set to accepted.` );
    res.status( 200 ).json( { message: 'Product status changed to accepted', product: updatedProduct } );
  } catch ( error ) {
    console.error( "productRoutes.js - /:id/accept: Error accepting product:", error );
    res.status( 500 ).json( { message: 'Server error accepting product' } );
  }
} );

app.patch( '/api/products/:id/reject', moderatorAuth, async ( req, res ) => {
  console.log( `productRoutes.js - /:id/reject: Request to reject product ${ req.params.id }.` );
  try {
    const productId = req.params.id;
    const updatedProduct = await Product.findByIdAndUpdate(
      productId,
      { $set: { status: 'rejected' } },
      { new: true }
    );
    if ( !updatedProduct ) { return res.status( 404 ).send( { message: 'Product not found.' } ); }
    console.log( `productRoutes.js - /:id/reject: Product ${ productId } status set to rejected.` );
    res.status( 200 ).json( { message: 'Product status changed to rejected', product: updatedProduct } );
  } catch ( error ) {
    console.error( "productRoutes.js - /:id/reject: Error rejecting product:", error );
    res.status( 500 ).json( { message: 'Server error rejecting product', error: error.message } );
  }
} );




// --- Admin Only Product Actions ---

app.delete( '/api/products/admin-delete/:id', adminAuth, async ( req, res ) => {
  console.log( `productRoutes.js - /admin-delete/:id: Request to delete product ${ req.params.id } by admin.` );
  try {
    const productId = req.params.id;
    const deletedProduct = await Product.findByIdAndDelete( productId );
    if ( !deletedProduct ) { return res.status( 404 ).json( { message: 'Product not found.' } ); }
    console.log( `productRoutes.js - /admin-delete/:id: Product ${ productId } permanently deleted.` );
    res.status( 200 ).json( { message: 'Product permanently deleted by admin.' } );
  } catch ( error ) {
    console.error( "productRoutes.js - /admin-delete: Error deleting product by admin:", error );
    res.status( 500 ).json( { message: 'Server error deleting product', error: error.message } );
  }
} );

app.patch( '/api/products/:id/upvote', verifyToken, async ( req, res ) => {
  const productId = req.params.id;
  const userUid = req.decoded.uid;

  try {
    const product = await Product.findById( productId );
    if ( !product ) { return res.status( 404 ).json( { message: 'Product not found.' } ); }

    if ( product.owner.id === userUid ) {
      return res.status( 403 ).json( { message: 'Forbidden: You cannot upvote your own product.' } );
    }

    // Toggle upvote logic
    if ( product.upvotedBy.includes( userUid ) ) {
      product.upvotes -= 1;
      product.upvotedBy = product.upvotedBy.filter( uid => uid !== userUid );
      await product.save();
      return res.status( 200 ).json( { message: 'Product downvoted successfully', upvotes: product.upvotes } );
    } else {
      product.upvotes += 1;
      product.upvotedBy.push( userUid );
      await product.save();
      return res.status( 200 ).json( { message: 'Product upvoted successfully', upvotes: product.upvotes } );
    }
  } catch ( error ) {
    console.error( "productRoutes.js - /:id/upvote: Error upvoting product:", error );
    res.status( 500 ).json( { message: 'Server error upvoting product', error: error.message } );
  }
} );




app.get( '/', ( req, res ) => {
  res.send( 'Hello from appOrbit Server..' )
} )

app.listen( port, () => {
  console.log( `plantNet is running on port ${ port }` )
} )