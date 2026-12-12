import { AmplifyApiGraphQlResourceStackTemplate } from '@aws-amplify/cli-extensibility-helper';

export function override(resources: AmplifyApiGraphQlResourceStackTemplate) {
  if (resources.api && resources.api.GraphQLAPI) {
    resources.api.GraphQLAPI.xrayEnabled = true
    // The endpoint is reachable from the internet. Do not publish the schema to
    // callers, and bound how deep a single query can nest. The deepest query the
    // application sends is four levels.
    resources.api.GraphQLAPI.addPropertyOverride('IntrospectionConfig', 'DISABLED')
    resources.api.GraphQLAPI.addPropertyOverride('QueryDepthLimit', 10)
    resources.api.GraphQLAPI.addPropertyOverride('LogConfig', {
      FieldLogLevel: 'ERROR',
      ExcludeVerboseContent: true,
      CloudWatchLogsRoleArn: {
        'Fn::Join': [
          '',
          [
            'arn:aws:iam::',
            { Ref: 'AWS::AccountId' },
            ':role/AppsyncCloudWatchRole-',
            { Ref: 'env' },
          ],
        ],
      },
    })
  }
}
