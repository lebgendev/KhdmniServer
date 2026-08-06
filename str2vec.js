import { pipeline } from '@huggingface/transformers';

let extractorPromise = null;

export default async function str_to_vec(str, type = 'query') {
    if (!extractorPromise) {
        extractorPromise = pipeline('feature-extraction', 'Xenova/multilingual-e5-small');
    }
    const extractor = await extractorPromise;

  
    const prefixedStr = `${type}: ${str}`;

    
    const output = await extractor(prefixedStr, { 
        pooling: 'mean',  
        normalize: true  
    });

    return output.tolist()[0]; 
}