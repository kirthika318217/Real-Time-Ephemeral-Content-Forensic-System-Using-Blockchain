const express = require("express");
const mongoose = require("mongoose");
const crypto = require("crypto");
const cors = require("cors");
const multer = require("multer");
const fs = require("fs");
const PDFDocument = require("pdfkit");
const User = require("./models/User");

const app = express();
app.use(express.json());
app.use(cors());

app.use((req, res, next) => {
    console.log("Incoming:", req.method, req.url);
    next();
});

app.use("/uploads", express.static("uploads"));
app.use(express.static("public"));

if (!fs.existsSync("./uploads")) {
    fs.mkdirSync("./uploads");
}

mongoose.connect("mongodb://127.0.0.1:27017/ephemeralForensicDB")
.then(()=>console.log("MongoDB Connected"))

app.post("/register", async (req,res)=>{

    const {username,password,role} = req.body;

    const newUser = new User({
        username,
        password,
        role: role || "user"
    });

    await newUser.save();

    res.json({
        message:"User Registered Successfully"
    });

});

app.post("/login", async (req,res)=>{

    const {username,password} = req.body;

    const user = await User.findOne({username});

    if(!user){
        return res.status(401).json({
            message:"User not found"
        });
    }

    if(user.password !== password){
        return res.status(401).json({
            message:"Invalid password"
        });
    }

    res.json({
        message:"Login Successful",
        role:user.role
    });

});

function investigatorAuth(req,res,next){

    const authHeader = req.headers.authorization;

    if(!authHeader){
        res.setHeader("WWW-Authenticate","Basic");
        return res.status(401).send("Investigator Login Required");
    }

    const base64 = authHeader.split(" ")[1];
    const decoded = Buffer.from(base64,"base64").toString();

    const [username,password] = decoded.split(":");

    if(username === "investigator" && password === "kirthineo@217"){
        next();
    }else{
        return res.status(403).send("Access Denied. Investigator Only");
    }

}

const storage = multer.diskStorage({

    destination:function(req,file,cb){
        cb(null,"./uploads");
    },

    filename:function(req,file,cb){
        const cleanName = file.originalname.replace(/\s+/g,"_");
        cb(null,Date.now()+"-"+cleanName);
    }

});

const upload = multer({storage});

const MessageSchema = new mongoose.Schema({

    sender:String,
    receiver:String,
    content:String,
    imagePath:String,
    previousHash:String,
    currentHash:String,
    timestamp:{type:Date,default:Date.now},
    expiresAt:Date,
    deleted:{type:Boolean,default:false}

});

const Message = mongoose.model("Message",MessageSchema);

const AlertSchema = new mongoose.Schema({

    blockId:String,
    issue:String,
    createdAt:{type:Date,default:Date.now}

});

const Alert = mongoose.model("Alert",AlertSchema);


function generateHash(data){
    return crypto.createHash("sha256").update(data).digest("hex");
}


app.post("/send",upload.single("image"),async(req,res)=>{

    try{

        const {sender,receiver,content} = req.body;

        const imagePath = req.file
            ? req.file.path.replace(/\\/g,"/")
            : null;

        const lastMsg = await Message.findOne().sort({timestamp:-1});

        const previousHash = lastMsg
            ? lastMsg.currentHash
            : "GENESIS";

        const currentHash = generateHash(
            sender + receiver + content + imagePath + previousHash
        );

        const expiryTime = new Date(Date.now()+30000);

        const newMsg = new Message({
            sender,
            receiver,
            content,
            imagePath,
            previousHash,
            currentHash,
            expiresAt:expiryTime
        });

        await newMsg.save();

        res.json({
            message:"Message Sent Successfully"
        });

    }
    catch(err){
        res.status(500).json({error:err.message});
    }

});

app.post("/load",async(req,res)=>{

    const {sender,receiver} = req.body;

    const msg = await Message.findOne({
        sender,
        receiver,
        deleted:false
    }).sort({timestamp:-1});

    if(!msg){
        return res.json({
            message:"No Active Message"
        });
    }

    res.json({
        sender:msg.sender,
        receiver:msg.receiver,
        content:msg.content,
        image: msg.imagePath 
        ? `http://localhost:5000/${msg.imagePath}`
        : null,
        expiresAt:msg.expiresAt
    });

});

setInterval(async()=>{

    const now = new Date();

    const expired = await Message.find({
        expiresAt:{$lte:now},
        deleted:false
    });

    for(let msg of expired){
        msg.deleted = true;
        await msg.save();
        console.log("Deleted:",msg._id);
    }

},5000);


app.get("/forensic", investigatorAuth, async(req,res)=>{

    const data = await Message.find().sort({timestamp:-1});
    res.json(data);

});

app.get("/verify-chain", investigatorAuth, async (req, res) => {
    try {
        const messages = await Message.find().sort({ timestamp: 1 });

        if (messages.length === 0) {
            return res.json({
                alert: false,
                message: "No messages found"
            });
        }

        for (let i = 0; i < messages.length; i++) {

            const current = messages[i];

            // Recalculate current block hash
            const recalculatedHash = generateHash(
                current.sender +
                current.receiver +
                current.content +
                (current.imagePath || "") +
                current.previousHash
            );

            // Detect content tampering
            if (current.currentHash !== recalculatedHash) {

                await Alert.create({
                    blockId: current._id.toString(),
                    issue: "Message Content Modified"
                });

                return res.json({
                    alert: true,
                    issue: "Message Content Modified",
                    blockId: current._id,
                    storedHash: current.currentHash,
                    recalculatedHash: recalculatedHash
                });
            }

            // Detect blockchain link tampering
            if (i > 0) {
                const previous = messages[i - 1];

                if (current.previousHash !== previous.currentHash) {

                    await Alert.create({
                        blockId: current._id.toString(),
                        issue: "Blockchain Link Broken"
                    });

                    return res.json({
                        alert: true,
                        issue: "Blockchain Link Broken",
                        blockId: current._id,
                        storedPreviousHash: current.previousHash,
                        expectedPreviousHash: previous.currentHash
                    });
                }
            }
        }

        return res.json({
            alert: false,
            message: "Blockchain Safe"
        });

    } catch (error) {
        return res.status(500).json({
            alert: true,
            issue: error.message
        });
    }
});


app.get("/generate-report", investigatorAuth, async (req, res) => {

    try {
        const messages = await Message.find().sort({ timestamp: -1 });

        const doc = new PDFDocument();

        res.setHeader("Content-Type", "application/pdf");
        res.setHeader(
            "Content-Disposition",
            "attachment; filename=forensic-report.pdf"
        );

        doc.pipe(res);

        doc.fontSize(20).text("Evidence Report", {
            align: "center"
        });

        doc.moveDown();

        doc.fontSize(12).text(`Generated At: ${new Date()}`);
        doc.moveDown();

        for (let index = 0; index < messages.length; index++) {

            const msg = messages[index];

            doc.fontSize(14).text(`Evidence ${index + 1}`);
            doc.fontSize(12).text(`Block ID: ${msg._id}`);
            doc.text(`Sender: ${msg.sender}`);
            doc.text(`Receiver: ${msg.receiver}`);
            doc.text(`Message: ${msg.content}`);
            doc.text(`Timestamp: ${msg.timestamp}`);
            doc.text(`Previous Hash: ${msg.previousHash}`);
            doc.text(`Current Hash: ${msg.currentHash}`);

            if (msg.imagePath) {

                const filePath = msg.imagePath;

                try {

                    if (
                        filePath.endsWith(".jpg") ||
                        filePath.endsWith(".jpeg") ||
                        filePath.endsWith(".png")
                    ) {
                        doc.moveDown();
                        doc.text("Image Evidence:");
                        doc.image(filePath, {
                            fit: [250, 250],
                            align: "center"
                        });

                    } else if (filePath.endsWith(".pdf")) {

                        doc.moveDown();
                        doc.text("PDF Evidence Attached:");
                        doc.text(`File Path: ${filePath}`);
                    }

                } catch (err) {
                    console.log("File Error:", err);
                    doc.text("File not found.");
                }
            }

            doc.moveDown();
            doc.moveDown();
        }

        doc.end();

    } catch (error) {

        res.status(500).json({
            error: error.message
        });
    }
});

app.get("/test",(req,res)=>{
    res.send("Server Working");
});

const PORT = 5000;

app.listen(PORT,()=>{
    console.log("Server Running on Port 5000");
});