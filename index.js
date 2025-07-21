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




app.get( '/', ( req, res ) => {
  res.send( 'Hello from appOrbit Server..' )
} )

app.listen( port, () => {
  console.log( `plantNet is running on port ${ port }` )
} )