const mongoose = require( 'mongoose' );

const productSchema = new mongoose.Schema( {
    name: {
        type: String,
        required: true,
        trim: true,
    },
    image: {
        type: String,
        required: true,
    },
    description: {
        type: String,
        required: true,
    },
    tags: {
        type: [ String ],
        default: [],
    },
    upvotes: {
        type: Number,
        default: 0,
    },
    status: {
        type: String,
        enum: [ 'pending', 'accepted', 'rejected' ],
        default: 'pending',
    },
    isFeatured: {
        type: Boolean,
        default: false,
    },
    owner: {
        id: {
            type: String,
            required: true,
        },
        name: {
            type: String,
            required: true,
        },
        email: {
            type: String,
            required: true,
        }
    },
    // automatically add a 'createdAt' and 'updatedAt' field
}, { timestamps: true } );

// Create the Product model from the schema
const Product = mongoose.model( 'Product', productSchema );

module.exports = Product;
