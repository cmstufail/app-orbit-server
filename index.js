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
  photoURL: { type: String, default: 'https://i.ibb.co/1JthzCwR/character-default-avatar.png' },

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
        photoURL: userPhoto || 'https://i.ibb.co/1JthzCwR/character-default-avatar.png',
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
      membershipStatus: user.membershipStatus,
      name: user.name,
      photoURO: user.photoURL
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
  const reviewerName = req.decoded.name || req.decoded.email || 'Anonymous Reviewer';
  const reviewerImage = req.decoded.photoURL || 'https://i.ibb.co/L936N1j/male-avatar-profile-picture-vector.jpg';;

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


// --- 4. Moderator Specific Routes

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

// -- Moderator Specific Routes --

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


// -- User Routes--

app.post( '/api/users', async ( req, res ) => {
  const { uid, email, name, photo } = req.body;
  console.log( "userRoutes.js - POST /: Incoming user data:", { uid, email, name, photo } );
  if ( !uid || !email ) { return res.status( 400 ).json( { message: 'UID and email are required to create/update user.' } ); }
  try {
    let user = await User.findOne( { uid: uid } );
    console.log( "userRoutes.js - POST /: User found in DB (before update/create):", user ? user.uid : 'New User' );
    if ( user ) {
      user.name = name || user.name; user.photoURL = photo || user.photoURL;
      await user.save();
      console.log( "userRoutes.js - POST /: User updated successfully:", user.uid );
      return res.status( 200 ).json( { message: 'User updated successfully', user } );
    } else {
      user = new User( {
        uid: uid, email: email, name: name || 'Anonymous User',
        photoURL: photo || 'https://i.ibb.co/L936N1j/male-avatar-profile-picture-vector.jpg', role: 'user', membershipStatus: 'none'
      } );
      await user.save();
      console.log( "userRoutes.js - POST /: New user created successfully:", user.uid );
      return res.status( 201 ).json( { message: 'New user created successfully', user } );
    }
  } catch ( error ) {
    console.error( "userRoutes.js - POST /: Error creating/updating user in MongoDB:", error );
    if ( error.code === 11000 ) { return res.status( 409 ).json( { message: 'User with this UID or email already exists.' } ); }
    res.status( 500 ).json( { message: 'Internal server error during user sync', error: error.message } );
  }
} );

app.get( '/api/users/role/:email', verifyToken, async ( req, res ) => {
  const email = req.params.email;
  console.log( `userRoutes.js - /role/:email: Received request for email: ${ email }` );
  console.log( `userRoutes.js - /role/:email: Decoded JWT email: ${ req.decoded?.email }, UID: ${ req.decoded?.uid }` );
  if ( !req.decoded || req.decoded.email !== email ) {
    console.warn( `userRoutes.js - /role/:email: Forbidden access. Decoded: ${ req.decoded?.email }, Requested: ${ email }. Blocking.` );
    return res.status( 403 ).send( { message: 'Forbidden access: Cannot query role for other users' } );
  }
  try {
    const user = await User.findOne( { email: email } );
    console.log( `userRoutes.js - /role/:email: User found in DB:`, user ? user.uid : 'None' );
    if ( !user ) { return res.status( 404 ).send( { role: 'user', message: 'User not found in database, defaulting to user role.' } ); }
    const userRole = user.role.trim();
    console.log( `userRoutes.js - /role/:email: Retrieved role from DB (raw): '${ user.role }'` );
    console.log( `userRoutes.js - /role/:email: Trimmed role: '${ userRole }'` );
    console.log( `userRoutes.js - /role/:email: Returning role: '${ userRole }' for user ${ email }.` );
    res.status( 200 ).send( { role: userRole } );
  } catch ( error ) {
    console.error( "userRoutes.js - /role/:email: Error fetching user role:", error );
    res.status( 500 ).json( { message: 'Server error fetching user role', error: error.message } );
  }
} );

app.get( '/api/users/all-users', adminAuth, async ( req, res ) => {
  console.log( "userRoutes.js - /all-users: Admin requested all users." );
  try {
    const users = await User.find( {} ).sort( { createdAt: -1 } );
    res.status( 200 ).json( users );
  } catch ( error ) {
    console.error( "userRoutes.js - /all-users: Error fetching all users:", error );
    res.status( 500 ).json( { message: 'Server error fetching all users', error: error.message } );
  }
} );

app.get( '/api/users/profile/:email', verifyToken, async ( req, res ) => {
  const email = req.params.email;
  console.log( `userRoutes.js - /profile/:email: Request for profile of ${ email }` );
  if ( !req.decoded || req.decoded.email !== email ) {
    console.warn( `userRoutes.js - /profile/:email: Forbidden access. Decoded: ${ req.decoded?.email }, Requested: ${ email }` );
    return res.status( 403 ).send( { message: 'Forbidden access: Cannot view other users\' profiles' } );
  }
  try {
    const user = await User.findOne( { email: email } );
    console.log( `userRoutes.js - /profile/:email: User found in DB (for profile):`, user ? user.uid : 'None' );
    if ( !user ) { return res.status( 404 ).send( { message: 'User profile not found.' } ); }
    res.status( 200 ).json( user );
  } catch ( error ) {
    console.error( "userRoutes.js - /profile/:email: Error fetching user profile:", error );
    res.status( 500 ).json( { message: 'Server error fetching user profile', error: error.message } );
  }
} );

app.patch( '/api/users/profile/:email', verifyToken, async ( req, res ) => {
  const email = req.params.email;
  const updateData = req.body;
  console.log( `userRoutes.js - /profile/:email (PATCH): Update request for ${ email }, data:`, updateData );
  if ( !req.decoded || req.decoded.email !== email ) {
    console.warn( `userRoutes.js - /profile/:email (PATCH): Forbidden access. Decoded: ${ req.decoded?.email }, Requested: ${ email }` );
    return res.status( 403 ).send( { message: 'Forbidden access: Cannot update other users\' profiles' } );
  }
  try {
    delete updateData.role; delete updateData.membershipStatus; delete updateData.membershipExpiry; delete updateData.uid;
    const updatedUser = await User.findOneAndUpdate(
      { email: email }, { $set: updateData }, { new: true, runValidators: true }
    );
    if ( !updatedUser ) { return res.status( 404 ).json( { message: 'User not found.' } ); }
    console.log( `userRoutes.js - /profile/:email (PATCH): Profile updated for ${ email }.` );
    res.status( 200 ).json( { message: 'Profile updated successfully', user: updatedUser } );
  } catch ( error ) {
    console.error( "userRoutes.js - /profile/:email (PATCH): Error updating user profile:", error );
    res.status( 500 ).json( { message: 'Server error updating profile', error: error.message } );
  }
} );

app.patch( '/api/users/make-moderator/:id', adminAuth, async ( req, res ) => {
  console.log( `userRoutes.js - /make-moderator/:id: Request to make user ${ req.params.id } moderator.` );
  try {
    const userId = req.params.id;
    const updatedUser = await User.findByIdAndUpdate(
      userId, { $set: { role: 'moderator' } }, { new: true }
    );
    if ( !updatedUser ) { return res.status( 404 ).send( { message: 'User not found.' } ); }
    console.log( `userRoutes.js - /make-moderator/:id: User ${ updatedUser.email } is now a Moderator.` );
    res.status( 200 ).json( { message: `${ updatedUser.name } is now a Moderator.`, user: updatedUser } );
  } catch ( error ) {
    console.error( "userRoutes.js - /make-moderator/:id: Error making user moderator:", error );
    res.status( 500 ).json( { message: 'Server error making user moderator', error: error.message } );
  }
} );

app.patch( '/api/users/make-admin/:id', adminAuth, async ( req, res ) => {
  console.log( `userRoutes.js - /make-admin/:id: Request to make user ${ req.params.id } admin.` );
  try {
    const userId = req.params.id;
    const updatedUser = await User.findByIdAndUpdate(
      userId, { $set: { role: 'admin' } }, { new: true }
    );
    if ( !updatedUser ) { return res.status( 404 ).send( { message: 'User not found.' } ); }
    console.log( `userRoutes.js - /make-admin/:id: User ${ updatedUser.email } is now an Admin.` );
    res.status( 200 ).json( { message: `${ updatedUser.name } is now an Admin.`, user: updatedUser } );
  } catch ( error ) {
    console.error( "userRoutes.js - /make-admin/:id: Error making user admin:", error );
    res.status( 500 ).json( { message: 'Server error making user admin', error: error.message } );
  }
} );

app.patch( '/api/users/update-membership/:email', verifyToken, async ( req, res ) => {
  const email = req.params.email;
  const { status, expiry } = req.body;
  console.log( `userRoutes.js - /update-membership/:email: Request to update membership for ${ email } to ${ status }.` );

  if ( req.decoded.email !== email ) {
    console.warn( `userRoutes.js - /update-membership/:email: Forbidden access. Decoded: ${ req.decoded?.email }, Requested: ${ email }` );
    return res.status( 403 ).send( { message: 'Forbidden: Cannot update other users\' membership' } );
  }

  if ( !status ) { return res.status( 400 ).json( { message: 'Membership status is required.' } ); }

  try {
    const updateData = { membershipStatus: status };
    if ( expiry ) { updateData.membershipExpiry = new Date( expiry ); }

    const updatedUser = await User.findOneAndUpdate(
      { email: email }, { $set: updateData }, { new: true, runValidators: true }
    );

    if ( !updatedUser ) { return res.status( 404 ).json( { message: 'User not found.' } ); }
    console.log( `userRoutes.js - /update-membership/:email: Membership updated for ${ email }.` );
    res.status( 200 ).json( { message: 'User membership updated successfully', user: updatedUser } );

  } catch ( error ) {
    console.error( "userRoutes.js - /update-membership/:email: Error updating user membership:", error );
    res.status( 500 ).json( { message: 'Server error updating user membership', error: error.message } );
  }
} );



// --- Admin Statistics Route ---

app.get( '/api/admin/stats', adminAuth, async ( req, res ) => {
  console.log( "Backend /api/admin/stats: Request received for admin statistics." );
  console.log( "Backend /api/admin/stats: req.decoded from JWT:", req.decoded );

  try {
    const totalProducts = await Product.countDocuments( {} );
    const acceptedProducts = await Product.countDocuments( { status: 'accepted' } );
    const pendingProducts = await Product.countDocuments( { status: 'pending' } );

    const totalUsers = await User.countDocuments( {} );
    const totalReviews = await Review.countDocuments( {} );

    const stats = {
      totalProducts,
      acceptedProducts,
      pendingProducts,
      totalUsers,
      totalReviews
    };
    console.log( "Backend /api/admin/stats: Returning stats:", stats );
    res.status( 200 ).json( stats );
  } catch ( err ) {
    console.error( 'Backend /api/admin/stats: Error in catch block:', err );
    res.status( 500 ).json( { message: 'Server error while fetching statistics.', error: err.message } );
  }
} );


// --- Coupon Routes ---
app.post( '/api/coupons', adminAuth, async ( req, res ) => {
  console.log( "couponRoutes.js - POST /: Admin requested to add new coupon." );
  try {
    const { couponCode, discountAmount, expiryDate, couponDescription } = req.body;
    if ( !couponCode || !discountAmount || !expiryDate || !couponDescription ) {
      return res.status( 400 ).json( { message: 'All fields are required.' } );
    }
    if ( isNaN( discountAmount ) || discountAmount < 0 ) {
      return res.status( 400 ).json( { message: 'Discount amount must be a non-negative number.' } );
    }
    if ( new Date( expiryDate ) <= new Date() ) {
      return res.status( 400 ).json( { message: 'Expiry date must be in the future.' } );
    }

    const newCoupon = new Coupon( { couponCode, discountAmount, expiryDate, couponDescription } );
    const savedCoupon = await newCoupon.save();
    console.log( "couponRoutes.js - POST /: Coupon added successfully:", savedCoupon.couponCode );
    res.status( 201 ).json( { message: 'Coupon added successfully', coupon: savedCoupon } );
  } catch ( error ) {
    if ( error.code === 11000 ) { return res.status( 409 ).json( { message: 'Coupon code already exists.' } ); }
    console.error( "couponRoutes.js - POST /: Error adding coupon:", error );
    res.status( 500 ).json( { message: 'Server error adding coupon', error: error.message } );
  }
} );

app.get( '/api/coupons', adminAuth, async ( req, res ) => {
  console.log( "couponRoutes.js - GET /: Admin requested all coupons." );
  try {
    const coupons = await Coupon.find( {} ).sort( { createdAt: -1 } );
    res.status( 200 ).json( coupons );
  } catch ( error ) {
    console.error( "couponRoutes.js - GET /: Error fetching all coupons:", error );
    res.status( 500 ).json( { message: 'Server error fetching coupons', error: error.message } );
  }
} );

app.get( '/api/coupons/valid', async ( req, res ) => {
  console.log( "couponRoutes.js - GET /valid: Request for valid coupons." );
  try {
    const validCoupons = await Coupon.find( { expiryDate: { $gt: new Date() } } ).sort( { expiryDate: 1 } );
    res.status( 200 ).json( validCoupons );
  } catch ( error ) {
    console.error( "couponRoutes.js - GET /valid: Error fetching valid coupons:", error );
    res.status( 500 ).json( { message: 'Server error fetching valid coupons', error: error.message } );
  }
} );

app.get( '/api/coupons/:code', async ( req, res ) => {
  const couponCode = req.params.code.toUpperCase();
  console.log( `couponRoutes.js - GET /:code: Request for coupon code: ${ couponCode }` );
  try {
    const coupon = await Coupon.findOne( { couponCode: couponCode } );
    if ( !coupon ) {
      return res.status( 404 ).json( { message: 'Coupon not found.' } );
    }
    if ( coupon.expiryDate <= new Date() ) {
      return res.status( 400 ).json( { message: 'Coupon has expired.' } );
    }
    res.status( 200 ).json( coupon );
  } catch ( error ) {
    console.error( "couponRoutes.js - GET /:code: Error fetching single coupon:", error );
    res.status( 500 ).json( { message: 'Server error fetching coupon', error: error.message } );
  }
} );

app.patch( '/api/coupons/:id', adminAuth, async ( req, res ) => {
  console.log( `couponRoutes.js - PATCH /:id: Admin requested to update coupon ${ req.params.id }.` );
  try {
    const { id } = req.params;
    const updateData = req.body;
    if ( updateData.expiryDate && new Date( updateData.expiryDate ) <= new Date() ) {
      return res.status( 400 ).json( { message: 'Expiry date must be in the future.' } );
    }
    const updatedCoupon = await Coupon.findByIdAndUpdate( id, updateData, { new: true, runValidators: true } );
    if ( !updatedCoupon ) { return res.status( 404 ).json( { message: 'Coupon not found.' } ); }
    console.log( `couponRoutes.js - PATCH /:id: Coupon ${ updatedCoupon.couponCode } updated.` );
    res.status( 200 ).json( { message: 'Coupon updated successfully', coupon: updatedCoupon } );
  } catch ( error ) {
    if ( error.code === 11000 ) { return res.status( 409 ).json( { message: 'Coupon code already exists.' } ); }
    console.error( "couponRoutes.js - PATCH /:id: Error updating coupon:", error );
    res.status( 500 ).json( { message: 'Server error updating coupon', error: error.message } );
  }
} );

app.delete( '/api/coupons/:id', adminAuth, async ( req, res ) => {
  console.log( `couponRoutes.js - DELETE /:id: Admin requested to delete coupon ${ req.params.id }.` );
  try {
    const { id } = req.params;
    const deletedCoupon = await Coupon.findByIdAndDelete( id );
    if ( !deletedCoupon ) { return res.status( 404 ).json( { message: 'Coupon not found.' } ); }
    console.log( `couponRoutes.js - DELETE /:id: Coupon ${ deletedCoupon.couponCode } deleted.` );
    res.status( 200 ).json( { message: 'Coupon deleted successfully', coupon: deletedCoupon } );
  } catch ( error ) {
    console.error( "couponRoutes.js - DELETE /:id: Error deleting coupon:", error );
    res.status( 500 ).json( { message: 'Server error deleting coupon', error: error.message } );
  }
} );


// --- Moderator Specific Product Routes  ---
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
    console.error( "productRoutes.js - /reported: CRITICAL ERROR fetching reported products (check Product Model schema and DB data):", error );
    res.status( 500 ).json( { message: 'Server error fetching reported products', error: error.message } );
  }
} );

// --- Payment Routes ---
app.post( '/api/payments/create-payment-intent', verifyToken, async ( req, res ) => {
  const { amount, couponCode, userEmail, userName } = req.body;
  const initialAmount = parseFloat( amount );
  let finalAmount = initialAmount;
  let appliedCouponData = null;

  console.log( `Backend /api/payments/create-payment-intent: Request for amount: ${ initialAmount }, email: ${ userEmail }, coupon: ${ couponCode }` );
  console.log( "Backend /api/payments/create-payment-intent: req.decoded from JWT:", req.decoded );

  if ( isNaN( initialAmount ) || initialAmount <= 0 ) {
    console.warn( "Backend /api/payments/create-payment-intent: Invalid amount." );
    return res.status( 400 ).send( { message: 'Invalid amount provided.' } );
  }

  try {
    if ( !req.decoded || req.decoded.email !== userEmail ) {
      console.warn( `Backend /api/payments/create-payment-intent: Forbidden access. Decoded: ${ req.decoded?.email }, Requested: ${ userEmail }.` );
      return res.status( 403 ).send( { message: 'Forbidden access: Email mismatch.' } );
    }

    const user = await User.findOne( { email: userEmail } );
    if ( !user ) {
      console.warn( `Backend /api/payments/create-payment-intent: User not found in DB: ${ userEmail }.` );
      return res.status( 404 ).send( { message: 'User not found in database.' } );
    }

    if ( couponCode ) {
      const coupon = await Coupon.findOne( { couponCode: couponCode.toUpperCase() } );
      if ( coupon && coupon.isValid() ) {
        finalAmount = initialAmount - coupon.discountAmount;
        if ( finalAmount < 0 ) finalAmount = 0;
        appliedCouponData = { couponCode: coupon.couponCode, discountAmount: coupon.discountAmount };
        console.log( `Backend /api/payments/create-payment-intent: Coupon '${ couponCode }' applied. Final amount: ${ finalAmount }` );
      } else {
        console.warn( `Backend /api/payments/create-payment-intent: Invalid or expired coupon code: ${ couponCode }.` );
      }
    }

    const finalAmountInCents = Math.round( finalAmount * 100 );

    const paymentIntent = await stripe.paymentIntents.create( {
      amount: finalAmountInCents,
      currency: "usd",
      metadata: { userEmail, userName, userId: user._id.toString(), paymentFor: 'membership_subscription', originalAmount: initialAmount, finalAmount, couponCode: appliedCouponData?.couponCode || 'N/A', couponDiscount: appliedCouponData?.discountAmount || 0 },
    } );

    console.log( `Backend /api/payments/create-payment-intent: Payment Intent created for ${ userEmail }. Client Secret: ${ paymentIntent.client_secret.substring( 0, 10 ) }...` );
    res.status( 200 ).send( { clientSecret: paymentIntent.client_secret } );

  } catch ( error ) {
    console.error( "Backend /api/payments/create-payment-intent: CRITICAL ERROR creating payment intent:", error );
    res.status( 500 ).json( { message: 'Server error while creating payment intent.', error: error.message } );
  }
} );

app.post( '/api/payments/confirm-payment', verifyToken, async ( req, res ) => {
  const { paymentIntentId, userEmail, userName, amount, couponCodeUsed, couponDiscount, membershipPlan } = req.body;

  console.log( `Backend /api/payments/confirm-payment: Confirmation request for Payment Intent: ${ paymentIntentId }` );

  if ( !paymentIntentId || !userEmail || !amount ) {
    return res.status( 400 ).send( { message: 'Payment Intent ID, user email, and amount are required.' } );
  }

  try {
    const paymentIntent = await stripe.paymentIntents.retrieve( paymentIntentId );

    if ( paymentIntent.status !== 'succeeded' ) {
      console.warn( `Backend /api/payments/confirm-payment: Payment Intent ${ paymentIntentId } status is not succeeded: ${ paymentIntent.status }` );
      return res.status( 400 ).send( { message: `Payment not successful. Status: ${ paymentIntent.status }.` } );
    }

    const user = await User.findOne( { email: userEmail } );
    if ( !user ) {
      console.error( `Backend /api/payments/confirm-payment: User not found in DB for email: ${ userEmail }.` );
      return res.status( 404 ).send( { message: 'User not found in database for membership update.' } );
    }

    const newExpiryDate = new Date();
    newExpiryDate.setMonth( newExpiryDate.getMonth() + 1 );

    user.membershipStatus = membershipPlan?.planId === 'monthly_basic' ? 'subscribed' : 'premium';
    user.membershipExpiry = newExpiryDate;
    await user.save();
    console.log( `Backend /api/payments/confirm-payment: User ${ userEmail } membership updated to ${ user.membershipStatus }.` );

    const newPayment = new Payment( {
      transactionId: paymentIntentId,
      userEmail: userEmail,
      userName: userName,
      userId: user._id,
      amount: amount,
      currency: paymentIntent.currency,
      paymentFor: 'membership_subscription',
      membershipPlan: membershipPlan,
      couponCodeUsed: couponCodeUsed,
      couponDiscount: couponDiscount,
      stripeCustomerId: paymentIntent.customer,
      stripePaymentIntentId: paymentIntent.id,
      status: paymentIntent.status,
    } );
    await newPayment.save();
    console.log( `Backend /api/payments/confirm-payment: Payment record created for ${ userEmail }.` );

    res.status( 200 ).json( { message: 'Payment successful and membership updated!', user: user } );

  } catch ( error ) {
    console.error( "Backend /api/payments/confirm-payment: Error confirming payment or updating membership:", error );
    res.status( 500 ).json( { message: 'Server error processing payment confirmation.', error: error.message } );
  }
} );

app.get( '/api/payments/history/:userEmail', verifyToken, async ( req, res ) => {
  const userEmail = req.params.userEmail;
  console.log( `Backend /api/payments/history/:userEmail: Request for payment history of ${ userEmail }.` );

  if ( req.decoded.email !== userEmail ) {
    console.warn( `Backend /api/payments/history/:userEmail: Forbidden access. Decoded: ${ req.decoded?.email }, Requested: ${ userEmail }. Blocking.` );
    return res.status( 403 ).send( { message: 'Forbidden access: Cannot view other users\' payment history' } );
  }

  try {
    const userPayments = await Payment.find( { userEmail: userEmail } ).sort( { createdAt: -1 } );
    res.status( 200 ).json( userPayments );
  } catch ( error ) {
    console.error( "Backend /api/payments/history/:userEmail: Error fetching payment history:", error );
    res.status( 500 ).json( { message: 'Server error fetching payment history', error: error.message } );
  }
} );

app.get( '/api/payments/all', adminAuth, async ( req, res ) => {
  console.log( "Backend /api/payments/all: Admin requested all payments." );
  try {
    const allPayments = await Payment.find( {} ).sort( { createdAt: -1 } );
    res.status( 200 ).json( allPayments );
  } catch ( error ) {
    console.error( "Backend /api/payments/all: Error fetching all payments:", error );
    res.status( 500 ).json( { message: 'Server error fetching all payments', error: error.message } );
  }
} );

app.get( '/', ( req, res ) => {
  res.send( 'Hello from appOrbit Server..' )
} )

app.listen( port, () => {
  console.log( `plantNet is running on port ${ port }` )
} )